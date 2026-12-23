from __future__ import annotations

from datetime import UTC, datetime, timedelta
from typing import Any

from fastapi import APIRouter, Depends, Query

from sentinelx.config import Settings, get_settings
from sentinelx.db.client import get_db
from sentinelx.db.repositories import StatsRepository
from sentinelx.security.rbac import require_roles

router = APIRouter(prefix="/stats", tags=["stats"])


@router.get("/overview")
async def overview(
    settings: Settings = Depends(get_settings),
    _user: dict[str, Any] = Depends(require_roles()),
    hours: int = Query(default=24, ge=1, le=168),
) -> dict[str, Any]:
    since = datetime.now(UTC) - timedelta(hours=hours)
    repo = StatsRepository(get_db(settings))
    return await repo.overview(since=since, hours=hours)
