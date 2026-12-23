from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query, status

from sentinelx.api.serialization import public_doc
from sentinelx.config import Settings, get_settings
from sentinelx.db.client import get_db
from sentinelx.db.repositories import EventRepository, decode_cursor
from sentinelx.security.rbac import require_roles

router = APIRouter(prefix="/events", tags=["events"])


def _parse_time(value: str | None, field: str) -> datetime | None:
    if value is None:
        return None
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST, detail=f"invalid {field}"
        ) from exc
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=UTC)
    return parsed.astimezone(UTC)


@router.get("")
async def list_events(
    settings: Settings = Depends(get_settings),
    user: dict[str, Any] = Depends(require_roles()),
    event_type: str | None = Query(default=None, max_length=64),
    source: str | None = Query(default=None, max_length=64),
    host: str | None = Query(default=None, max_length=255),
    q: str | None = Query(default=None, max_length=200),
    start: str | None = Query(default=None),
    end: str | None = Query(default=None),
    limit: int = Query(default=50, ge=1, le=200),
    cursor: str | None = Query(default=None),
) -> dict[str, Any]:
    start_at = _parse_time(start, "start")
    end_at = _parse_time(end, "end")
    if start_at and end_at and start_at > end_at:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST, detail="start must be before end"
        )
    after = None
    if cursor:
        try:
            after = decode_cursor(cursor)
        except ValueError as exc:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST, detail="invalid cursor"
            ) from exc
    repo = EventRepository(get_db(settings))
    docs, next_cursor = await repo.list_page(
        event_type=event_type,
        source=source,
        host=host,
        query=q,
        start=start_at,
        end=end_at,
        limit=limit,
        after=after,
    )
    include_raw = user.get("role") != "viewer"
    items: list[dict[str, Any]] = []
    for doc in docs:
        item = public_doc(doc)
        if not include_raw:
            item.pop("raw", None)
            item.pop("raw_json", None)
        items.append(item)
    return {"items": items, "next_cursor": next_cursor}
