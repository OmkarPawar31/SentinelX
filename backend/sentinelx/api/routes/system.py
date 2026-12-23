from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, Request

from sentinelx.pipeline.metrics import Metrics
from sentinelx.security.rbac import require_roles

router = APIRouter(tags=["system"])


@router.get("/health")
async def health() -> dict[str, str]:
    return {"status": "ok"}


@router.get("/system/metrics")
async def metrics(
    request: Request,
    _user: dict[str, Any] = Depends(require_roles("admin")),
) -> dict[str, int]:
    state = request.app.state
    metrics: Metrics = state.metrics
    return metrics.snapshot(
        queue_depth=state.queue.depth,
        late_events=state.engine.late_events,
        key_cap_hits=state.engine.key_cap_hits,
    )
