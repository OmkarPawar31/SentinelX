from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

from sentinelx.collectors.base import ParseContext
from sentinelx.normalisation.dedup import compute_dedup_hash, event_id_from_hash
from sentinelx.normalisation.models import NormalizedEvent, ParserInfo, ProcessInfo
from sentinelx.normalisation.timestamps import ensure_utc


def _clean_str(value: Any) -> str | None:
    if value is None:
        return None
    cleaned = value.strip() if isinstance(value, str) else str(value).strip()
    if cleaned in {"-", "", "%%1793", "N/A"}:
        return None
    return cleaned


def _norm_ip(value: Any) -> str | None:
    ip = _clean_str(value)
    if ip in {None, "::1", "127.0.0.1", "0.0.0.0", "localhost", "-"}:  # noqa: S104
        # keep original in fields by caller; normalized is None
        return None
    return ip


def _norm_user(value: Any) -> str | None:
    user = _clean_str(value)
    if user is None:
        return None
    # strip DOMAIN\ prefix
    if "\\" in user:
        user = user.split("\\", 1)[1]
    return user or None


def _parse_time(value: Any) -> datetime | None:
    if isinstance(value, datetime):
        return ensure_utc(value)
    if not isinstance(value, str):
        return None
    raw = value.strip()
    if not raw:
        return None
    # common PowerShell/ISO formats
    for fmt in (
        "%Y-%m-%dT%H:%M:%S.%fZ",
        "%Y-%m-%dT%H:%M:%SZ",
        "%Y-%m-%dT%H:%M:%S.%f%z",
        "%Y-%m-%dT%H:%M:%S%z",
        "%Y-%m-%d %H:%M:%S.%f",
        "%Y-%m-%d %H:%M:%S",
        "%m/%d/%Y %I:%M:%S %p",
    ):
        try:
            dt = datetime.strptime(raw, fmt)
            return ensure_utc(dt)
        except ValueError:
            continue
    try:
        # Python 3.11+ fromisoformat handles +00:00
        dt = datetime.fromisoformat(raw.replace("Z", "+00:00"))
        return ensure_utc(dt)
    except ValueError:
        return None


class WindowsParser:
    name = "windows"
    version = "1.0.0"

    def parse(self, item: dict[str, Any], ctx: ParseContext) -> NormalizedEvent | None:
        data = item.get("json")
        if not isinstance(data, dict):
            return None
        event_id = data.get("EventID") or data.get("event_id")
        if event_id is None:
            return None
        try:
            event_id_int = int(event_id)
        except (TypeError, ValueError):
            return None
        channel = _clean_str(data.get("Channel")) or ""
        ed = data.get("EventData")
        if not isinstance(ed, dict):
            ed = {}

        ts = _parse_time(data.get("TimeCreated") or data.get("@timestamp") or data.get("UtcTime"))
        if ts is None:
            return None

        hostname = _clean_str(data.get("Computer")) or ctx.hostname
        raw = str(item.get("raw_json") or "")[:8192] or None

        event_type = "unknown"
        outcome = None
        user = None
        target_user = None
        source_ip = None
        logon_type = None
        process = ProcessInfo()
        fields: dict[str, Any] = {"event_id": event_id_int, "channel": channel}

        if event_id_int == 4625 and channel.lower() == "security":
            event_type = "authentication_failure"
            outcome = "failure"
            user = _norm_user(ed.get("TargetUserName"))
            source_ip = _norm_ip(ed.get("IpAddress"))
            logon_type = _clean_str(ed.get("LogonType"))
            fields["original_source_ip"] = _clean_str(ed.get("IpAddress"))
        elif event_id_int == 4624 and channel.lower() == "security":
            event_type = "authentication_success"
            outcome = "success"
            user = _norm_user(ed.get("TargetUserName"))
            source_ip = _norm_ip(ed.get("IpAddress"))
            logon_type = _clean_str(ed.get("LogonType"))
            fields["original_source_ip"] = _clean_str(ed.get("IpAddress"))
        elif event_id_int == 4720 and channel.lower() == "security":
            event_type = "account_created"
            target_user = _norm_user(ed.get("TargetUserName"))
            user = _norm_user(ed.get("SubjectUserName"))
        elif event_id_int == 4732 and channel.lower() == "security":
            event_type = "group_member_added"
            target_user = _norm_user(ed.get("MemberName") or ed.get("TargetUserName"))
            user = _norm_user(ed.get("SubjectUserName"))
            fields["group"] = _clean_str(ed.get("TargetUserName") or ed.get("GroupName"))
        elif event_id_int == 1102 and channel.lower() == "security":
            event_type = "log_cleared"
            user = _norm_user(ed.get("SubjectUserName"))
        elif event_id_int == 1 and "sysmon" in channel.lower():
            event_type = "process_created"
            user = _norm_user(ed.get("User"))
            process = ProcessInfo(
                image=_clean_str(ed.get("Image")),
                cmdline=_clean_str(ed.get("CommandLine")),
                parent_image=_clean_str(ed.get("ParentImage")),
            )
        else:
            return None

        dedup = compute_dedup_hash(
            dataset_id=ctx.dataset_id,
            source=ctx.source,
            hostname=hostname,
            timestamp=ts,
            event_type=event_type,
            user=user,
            source_ip=source_ip,
            raw=raw,
        )
        return NormalizedEvent(
            event_id=event_id_from_hash(dedup),
            timestamp=ts,
            ingested_at=datetime.now(UTC),
            source="windows",
            hostname=hostname,
            event_type=event_type,  # type: ignore[arg-type]
            outcome=outcome,
            user=user,
            target_user=target_user,
            source_ip=source_ip,
            logon_type=logon_type,
            process=process,
            dedup_hash=dedup,
            raw=raw,
            fields=fields,
            parser=ParserInfo(name=self.name, version=self.version),
            dataset_id=ctx.dataset_id,
        )
