from __future__ import annotations

import re
from datetime import UTC, datetime
from typing import Any

from sentinelx.collectors.base import ParseContext
from sentinelx.normalisation.dedup import compute_dedup_hash, event_id_from_hash
from sentinelx.normalisation.models import NormalizedEvent, ParserInfo, ProcessInfo
from sentinelx.normalisation.timestamps import parse_syslog_timestamp

# Anchored, bounded patterns (no nested unbounded quantifiers)
_TS = r"(?P<mon>[A-Z][a-z]{2})\s+(?P<day>\d{1,2})\s+(?P<time>\d{2}:\d{2}:\d{2})"
_HOST = r"(?P<host>[^\s]{1,255})"
_PROC = r"(?:sshd|sudo|useradd|usermod|gpasswd|groupadd)\S*"
_PREFIX = re.compile(rf"^{_TS}\s+{_HOST}\s+{_PROC}(?:\[\d{{1,10}}\])?:\s+(?P<msg>.+)$")

_FAILED = re.compile(
    r"^Failed password for (?:invalid user\s+)?(?P<user>\S{1,128}) "
    r"from (?P<ip>[^\s]{1,64}) port (?P<port>\d{1,5}) ssh2$"
)
_INVALID_USER = re.compile(
    r"^Invalid user (?P<user>\S{1,128}) from (?P<ip>[^\s]{1,64})(?: port (?P<port>\d{1,5}))?$"
)
_ACCEPTED = re.compile(
    r"^Accepted (?P<method>password|publickey) for (?P<user>\S{1,128}) "
    r"from (?P<ip>[^\s]{1,64}) port (?P<port>\d{1,5})(?: ssh2)?$"
)
_USERADD = re.compile(r"^new user: name=(?P<user>\S{1,128}),")
_GROUP_ADD = re.compile(
    r"^(?:(?P<user>\S{1,128})\s+)?(?:added to group|add)\s+"
    r"['\"]?(?P<group>\S{1,128})['\"]?(?:.*name=(?P<user2>\S{1,128}))?.*$",
    re.IGNORECASE,
)
_USERMOD_GROUP = re.compile(r".*\b(?:sudo|wheel|admin)\b.*\b(?P<user>[A-Za-z0-9_.-]{1,128})\b")


def _norm_ip(ip: str | None) -> str | None:
    if not ip:
        return None
    ip = ip.strip()
    if ip in {"-", "", "::1", "127.0.0.1"}:
        return None
    return ip


def _norm_user(user: str | None) -> str | None:
    if not user:
        return None
    user = user.strip()
    return user if user and user != "-" else None


class LinuxAuthParser:
    name = "linux_auth"
    version = "1.0.0"

    def parse(self, item: dict[str, Any], ctx: ParseContext) -> NormalizedEvent | None:
        line = item.get("line")
        if not isinstance(line, str) or not line.strip():
            return None
        raw = line[:8192]
        m = _PREFIX.match(raw)
        if not m:
            return None
        ts = parse_syslog_timestamp(
            m.group("mon"),
            m.group("day"),
            m.group("time"),
            default_tz=ctx.default_tz,
            default_year=ctx.default_year,
        )
        msg = m.group("msg")
        hostname = m.group("host") or ctx.hostname

        event_type = "unknown"
        outcome = None
        user = None
        target_user = None
        source_ip = None
        program = raw.split(" ", 4)[3].split("[")[0] if len(raw.split()) > 4 else None
        fields: dict[str, Any] = {"program": program}

        m_fail = _FAILED.match(msg)
        m_invalid = _INVALID_USER.match(msg)
        m_ok = _ACCEPTED.match(msg)
        if m_fail:
            event_type = "authentication_failure"
            outcome = "failure"
            user = _norm_user(m_fail.group("user"))
            source_ip = _norm_ip(m_fail.group("ip"))
            fields["invalid_user"] = "invalid user" in msg
            fields["port"] = m_fail.group("port")
        elif m_invalid:
            event_type = "authentication_failure"
            outcome = "failure"
            user = _norm_user(m_invalid.group("user"))
            source_ip = _norm_ip(m_invalid.group("ip"))
            fields["invalid_user"] = True
            if m_invalid.group("port"):
                fields["port"] = m_invalid.group("port")
        elif m_ok:
            event_type = "authentication_success"
            outcome = "success"
            user = _norm_user(m_ok.group("user"))
            source_ip = _norm_ip(m_ok.group("ip"))
            fields["method"] = m_ok.group("method")
            fields["port"] = m_ok.group("port")
        elif "useradd" in raw and "new user:" in msg:
            m_ua = _USERADD.search(msg)
            if m_ua:
                event_type = "account_created"
                target_user = _norm_user(m_ua.group("user"))
        elif ("usermod" in raw or "gpasswd" in raw) and re.search(r"\b(sudo|wheel|admin)\b", msg):
            event_type = "group_member_added"
            m_grp = re.search(r"\b(sudo|wheel|admin)\b", msg)
            if m_grp:
                fields["group"] = m_grp.group(1)
            # best-effort extraction
            m_name = re.search(r"name=(?P<user>[A-Za-z0-9_.-]{1,128})", msg)
            if m_name:
                target_user = _norm_user(m_name.group("user"))
            else:
                # usermod: "add 'mallory' to group 'sudo'" or gpasswd -a user group
                m_add = re.search(
                    r"add\s+['\"]?(?P<user>[A-Za-z0-9_.-]{1,128})['\"]?\s+to\s+group",
                    msg,
                )
                m_ga = re.search(r"\b-a\s+(?P<user>[A-Za-z0-9_.-]{1,128})\b", msg)
                pick = m_add or m_ga
                if pick:
                    target_user = _norm_user(pick.group("user"))

        if event_type == "unknown":
            # still return None for unrecognized lines? keep unknown only when clearly auth-related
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
            source="linux_auth",
            hostname=hostname,
            event_type=event_type,  # type: ignore[arg-type]
            outcome=outcome,
            user=user,
            target_user=target_user,
            source_ip=source_ip,
            logon_type=None,
            process=ProcessInfo(),
            dedup_hash=dedup,
            raw=raw[:8192],
            fields=fields,
            parser=ParserInfo(name=self.name, version=self.version),
            dataset_id=ctx.dataset_id,
        )
