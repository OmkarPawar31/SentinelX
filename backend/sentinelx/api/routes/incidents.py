from __future__ import annotations

import base64
from datetime import UTC, datetime
from typing import Any, Literal

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from pydantic import BaseModel, ConfigDict, Field

from sentinelx.api.serialization import public_doc, serialize
from sentinelx.config import Settings, get_settings
from sentinelx.db.client import get_db
from sentinelx.db.repositories import (
    AlertRepository,
    EventRepository,
    IncidentRepository,
    decode_score_cursor,
    write_audit_log,
)
from sentinelx.security.rbac import require_roles

router = APIRouter(prefix="/incidents", tags=["incidents"])

IncidentStatus = Literal["open", "investigating", "closed"]


class IncidentPatch(BaseModel):
    model_config = ConfigDict(extra="forbid")

    status: IncidentStatus | None = None
    note: str | None = Field(default=None, max_length=2000)


def _aware(value: datetime) -> datetime:
    return value if value.tzinfo else value.replace(tzinfo=UTC)


def _timestamp(value: Any) -> datetime | None:
    if isinstance(value, datetime):
        return _aware(value).astimezone(UTC)
    if isinstance(value, str):
        try:
            parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
        except ValueError:
            return None
        return _aware(parsed).astimezone(UTC)
    return None


def _strings(value: Any) -> list[str]:
    if not isinstance(value, list):
        return []
    return [str(item) for item in value if item is not None]


def _encode_timeline_cursor(timestamp: datetime, order: int, identifier: str) -> str:
    raw = f"{timestamp.isoformat()}|{order}|{identifier}"
    return base64.urlsafe_b64encode(raw.encode("utf-8")).decode("ascii")


def _decode_timeline_cursor(cursor: str) -> tuple[datetime, int, str]:
    try:
        raw = base64.urlsafe_b64decode(cursor.encode("ascii")).decode("utf-8")
        timestamp, order, identifier = raw.split("|", 2)
        return _aware(datetime.fromisoformat(timestamp)), int(order), identifier
    except (ValueError, UnicodeDecodeError) as exc:
        raise ValueError("invalid cursor") from exc


def _strip_raw(event: dict[str, Any]) -> dict[str, Any]:
    cleaned = dict(event)
    cleaned.pop("_id", None)
    cleaned.pop("raw", None)
    return cleaned


@router.get("")
async def list_incidents(
    settings: Settings = Depends(get_settings),
    _user: dict[str, Any] = Depends(require_roles()),
    status_filter: IncidentStatus | None = Query(default=None, alias="status"),
    limit: int = Query(default=50, ge=1, le=200),
    cursor: str | None = Query(default=None),
) -> dict[str, Any]:
    after = None
    if cursor:
        try:
            after = decode_score_cursor(cursor)
        except ValueError as exc:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST, detail="invalid cursor"
            ) from exc
    repo = IncidentRepository(get_db(settings))
    docs, next_cursor = await repo.list_page(
        status=status_filter, limit=limit, after=after
    )
    return {"items": [public_doc(doc) for doc in docs], "next_cursor": next_cursor}


@router.get("/{incident_id}")
async def get_incident(
    incident_id: str,
    settings: Settings = Depends(get_settings),
    _user: dict[str, Any] = Depends(require_roles()),
) -> dict[str, Any]:
    repo = IncidentRepository(get_db(settings))
    doc = await repo.get_primary(incident_id)
    if doc is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Incident not found")
    return public_doc(doc)


@router.get("/{incident_id}/timeline")
async def incident_timeline(
    incident_id: str,
    settings: Settings = Depends(get_settings),
    user: dict[str, Any] = Depends(require_roles()),
    limit: int = Query(default=200, ge=1, le=200),
    cursor: str | None = Query(default=None),
) -> dict[str, Any]:
    db = get_db(settings)
    incidents = IncidentRepository(db)
    incident = await incidents.get_primary(incident_id)
    if incident is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Incident not found")

    after = None
    if cursor:
        try:
            after = _decode_timeline_cursor(cursor)
        except ValueError as exc:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST, detail="invalid cursor"
            ) from exc

    alert_ids = _strings(incident.get("alert_ids"))
    alerts = await AlertRepository(db).get_many_by_alert_ids(alert_ids)
    evidence_ids = [
        event_id
        for alert in alerts
        for event_id in _strings(alert.get("evidence_event_ids"))
    ]
    live_events = await EventRepository(db).get_many_by_event_ids(evidence_ids)
    live_by_id = {
        str(event["event_id"]): event
        for event in live_events
        if event.get("event_id") is not None
    }
    include_raw = user.get("role") != "viewer"

    ordered: list[tuple[datetime, int, str, dict[str, Any]]] = []
    seen_events: set[str] = set()
    for alert in alerts:
        snapshots = alert.get("evidence_snapshot")
        snapshot_by_id: dict[str, dict[str, Any]] = {}
        if isinstance(snapshots, list):
            for snapshot in snapshots:
                if isinstance(snapshot, dict) and snapshot.get("event_id") is not None:
                    snapshot_by_id[str(snapshot["event_id"])] = snapshot

        for event_id in _strings(alert.get("evidence_event_ids")):
            if event_id in seen_events:
                continue
            event = live_by_id.get(event_id) or snapshot_by_id.get(event_id)
            if event is None:
                continue
            seen_events.add(event_id)
            stamp = _timestamp(event.get("timestamp"))
            if stamp is None:
                continue
            rendered = dict(event) if include_raw else _strip_raw(event)
            ordered.append(
                (
                    stamp,
                    0,
                    event_id,
                    {"kind": "event", "timestamp": stamp, "event": rendered},
                )
            )

        marker_ts = _timestamp(alert.get("first_event_at"))
        if marker_ts is not None:
            marker = {
                "kind": "alert",
                "timestamp": marker_ts,
                "alert": {
                    "alert_id": alert.get("alert_id"),
                    "rule_id": alert.get("rule_id"),
                    "title": alert.get("title"),
                    "severity": alert.get("severity"),
                    "status": alert.get("status"),
                    "verdict": alert.get("verdict"),
                    "first_event_at": alert.get("first_event_at"),
                    "last_event_at": alert.get("last_event_at"),
                    "event_count": alert.get("event_count"),
                    "incident_id": alert.get("incident_id"),
                },
            }
            ordered.append((marker_ts, 1, str(alert.get("alert_id")), marker))

    ordered.sort(key=lambda item: (item[0], item[1], item[2]))
    if after is not None:
        ordered = [item for item in ordered if (item[0], item[1], item[2]) > after]

    has_more = len(ordered) > limit
    page = ordered[:limit]
    next_cursor = None
    if has_more and page:
        last = page[-1]
        next_cursor = _encode_timeline_cursor(last[0], last[1], last[2])
    return {"items": serialize([item[3] for item in page]), "next_cursor": next_cursor}


@router.patch("/{incident_id}")
async def patch_incident(
    incident_id: str,
    payload: IncidentPatch,
    request: Request,
    settings: Settings = Depends(get_settings),
    user: dict[str, Any] = Depends(require_roles("analyst", "admin")),
) -> dict[str, Any]:
    if not payload.model_fields_set:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST, detail="No fields to update"
        )
    db = get_db(settings)
    repo = IncidentRepository(db)
    existing = await repo.get_primary(incident_id)
    if existing is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Incident not found")
    primary_id = str(existing["incident_id"])

    fields: dict[str, Any] = {}
    if "status" in payload.model_fields_set:
        if payload.status is None:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST, detail="status cannot be null"
            )
        fields["status"] = payload.status
    effective_status = fields.get("status", existing.get("status"))
    if effective_status == "closed" and not payload.note:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="A note is required to close an incident",
        )

    note = None
    if payload.note:
        note = {
            "author": str(user.get("sub")),
            "ts": datetime.now(UTC),
            "text": payload.note,
        }

    doc = await repo.apply_patch(primary_id, fields=fields, note=note)
    if doc is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Incident not found")
    ip = request.client.host if request.client else None
    await write_audit_log(
        db,
        actor=str(user.get("sub")),
        action="incident_update",
        target=primary_id,
        result="success",
        ip=ip,
    )
    return public_doc(doc)
