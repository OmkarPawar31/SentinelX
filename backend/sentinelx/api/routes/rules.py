from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Request, status

from sentinelx.detection.models import Rule
from sentinelx.security.rbac import require_roles

router = APIRouter(prefix="/rules", tags=["rules"])


@router.get("")
async def list_rules(
    request: Request,
    _user: dict[str, Any] = Depends(require_roles()),
) -> dict[str, Any]:
    rules: list[Rule] = request.app.state.rules
    return {"items": [rule.model_dump(mode="json") for rule in rules]}


@router.get("/{rule_id}")
async def get_rule(
    rule_id: str,
    request: Request,
    _user: dict[str, Any] = Depends(require_roles()),
) -> dict[str, Any]:
    rules: list[Rule] = request.app.state.rules
    for rule in rules:
        if rule.id == rule_id:
            return rule.model_dump(mode="json")
    raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Rule not found")
