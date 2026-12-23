from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query, status

from sentinelx.api.serialization import public_doc
from sentinelx.config import Settings, get_settings
from sentinelx.db.client import get_db
from sentinelx.db.repositories import EvalRepository
from sentinelx.security.rbac import require_roles

router = APIRouter(prefix="/eval", tags=["evaluation"])


@router.get("/runs")
async def list_runs(
    settings: Settings = Depends(get_settings),
    _user: dict[str, Any] = Depends(require_roles()),
    limit: int = Query(default=20, ge=1, le=200),
) -> dict[str, Any]:
    docs = await EvalRepository(get_db(settings)).list_recent(limit=limit)
    return {"items": [public_doc(doc) for doc in docs]}


@router.get("/runs/{run_id}")
async def get_run(
    run_id: str,
    settings: Settings = Depends(get_settings),
    _user: dict[str, Any] = Depends(require_roles()),
) -> dict[str, Any]:
    doc = await EvalRepository(get_db(settings)).get(run_id)
    if doc is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Run not found")
    return public_doc(doc)
