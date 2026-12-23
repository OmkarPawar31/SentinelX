from __future__ import annotations

from datetime import UTC, datetime
from typing import Any, Literal

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from pydantic import BaseModel, ConfigDict, Field

from sentinelx.api.serialization import public_doc
from sentinelx.config import Settings, get_settings
from sentinelx.db.client import get_db
from sentinelx.db.repositories import AlertRepository, decode_cursor, write_audit_log
from sentinelx.security.rbac import require_roles

router = APIRouter(prefix="/alerts", tags=["alerts"])

AlertStatus = Literal["new", "investigating", "resolved"]
AlertVerdict = Literal["true_positive", "false_positive", "benign_true_positive"]
Severity = Literal["low", "medium", "high", "critical"]


class AlertPatch(BaseModel):
    model_config = ConfigDict(extra="forbid")

    status: AlertStatus | None = None
    verdict: AlertVerdict | None = None
    note: str | None = Field(default=None, max_length=2000)


def _aware(value: datetime | None) -> datetime | None:
    if value is None:
        return None
    return value if value.tzinfo else value.replace(tzinfo=UTC)


@router.get("")
async def list_alerts(
    request: Request,
    settings: Settings = Depends(get_settings),
    _user: dict[str, Any] = Depends(require_roles()),
    status_filter: AlertStatus | None = Query(default=None, alias="status"),
    severity: Severity | None = Query(default=None),
    rule_id: str | None = Query(default=None, max_length=16),
    start: datetime | None = Query(default=None),
    end: datetime | None = Query(default=None),
    limit: int = Query(default=50, ge=1, le=200),
    cursor: str | None = Query(default=None),
) -> dict[str, Any]:
    start = _aware(start)
    end = _aware(end)
    if start and end and start > end:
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
    repo = AlertRepository(get_db(settings))
    docs, next_cursor = await repo.list_page(
        status=status_filter,
        severity=severity,
        rule_id=rule_id,
        start=start,
        end=end,
        limit=limit,
        after=after,
    )
    return {"items": [public_doc(doc) for doc in docs], "next_cursor": next_cursor}


@router.get("/{alert_id}")
async def get_alert(
    alert_id: str,
    settings: Settings = Depends(get_settings),
    _user: dict[str, Any] = Depends(require_roles()),
) -> dict[str, Any]:
    repo = AlertRepository(get_db(settings))
    doc = await repo.get_by_alert_id(alert_id)
    if doc is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Alert not found")
    return public_doc(doc)


@router.patch("/{alert_id}")
async def patch_alert(
    alert_id: str,
    payload: AlertPatch,
    request: Request,
    settings: Settings = Depends(get_settings),
    user: dict[str, Any] = Depends(require_roles("analyst", "admin")),
) -> dict[str, Any]:
    if not payload.model_fields_set:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST, detail="No fields to update"
        )
    db = get_db(settings)
    repo = AlertRepository(db)
    existing = await repo.get_by_alert_id(alert_id)
    if existing is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Alert not found")

    fields: dict[str, Any] = {}
    if "status" in payload.model_fields_set:
        if payload.status is None:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST, detail="status cannot be null"
            )
        fields["status"] = payload.status
    if "verdict" in payload.model_fields_set:
        fields["verdict"] = payload.verdict

    effective_status = fields.get("status", existing.get("status"))
    effective_verdict = fields.get("verdict", existing.get("verdict"))
    if effective_status == "resolved" and not effective_verdict:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="A verdict is required to resolve an alert",
        )

    note = None
    if payload.note:
        note = {
            "author": str(user.get("sub")),
            "ts": datetime.now(UTC),
            "text": payload.note,
        }

    doc = await repo.apply_patch(alert_id, fields=fields, note=note)
    if doc is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Alert not found")
    ip = request.client.host if request.client else None
    await write_audit_log(
        db,
        actor=str(user.get("sub")),
        action="alert_update",
        target=alert_id,
        result="success",
        ip=ip,
    )
    return public_doc(doc)
