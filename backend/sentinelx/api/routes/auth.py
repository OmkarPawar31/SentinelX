from __future__ import annotations

from datetime import UTC, datetime
from typing import Any, cast

from fastapi import APIRouter, Depends, HTTPException, Request, Response, status
from pydantic import BaseModel, Field

from sentinelx.config import Settings, get_settings
from sentinelx.db.client import get_db
from sentinelx.db.repositories import write_audit_log
from sentinelx.security.passwords import verify_password
from sentinelx.security.rate_limit import RateLimiter
from sentinelx.security.rbac import get_current_user_claims
from sentinelx.security.tokens import create_access_token

router = APIRouter(prefix="/auth", tags=["auth"])
_login_limiter: RateLimiter | None = None


def _limiter(settings: Settings) -> RateLimiter:
    global _login_limiter
    limit = settings.rate_limit_login_per_minute
    if _login_limiter is None or _login_limiter.max_events != limit:
        _login_limiter = RateLimiter(max_events=limit, window_seconds=60)
    return _login_limiter


class LoginRequest(BaseModel):
    username: str = Field(min_length=1, max_length=128)
    password: str = Field(min_length=1, max_length=256)


class UserOut(BaseModel):
    username: str
    role: str


@router.post("/login")
async def login(
    payload: LoginRequest,
    request: Request,
    response: Response,
    settings: Settings = Depends(get_settings),
) -> dict[str, Any]:
    ip = request.client.host if request.client else None
    limiter = _limiter(settings)
    if not limiter.allow(ip or "unknown"):
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Too many login attempts",
        )
    db = get_db(settings)
    user = await db.users.find_one({"username": payload.username})
    now = datetime.now(UTC)
    generic = HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid credentials")

    if not user or not user.get("active", False):
        await write_audit_log(
            db, actor=payload.username, action="login", target="self", result="failure", ip=ip
        )
        raise generic

    locked_until = user.get("locked_until")
    if isinstance(locked_until, datetime):
        if locked_until.tzinfo is None:
            locked_until = locked_until.replace(tzinfo=UTC)
        if locked_until > now:
            await write_audit_log(
                db,
                actor=payload.username,
                action="login",
                target="self",
                result="locked",
                ip=ip,
            )
            raise generic

    if not verify_password(str(user["password_hash"]), payload.password):
        raw_failed = cast(int | float | str | None, user.get("failed_logins", 0))
        failed = int(raw_failed or 0) + 1
        update: dict[str, Any] = {"$set": {"failed_logins": failed}}
        if failed >= 5:
            from datetime import timedelta

            update["$set"]["locked_until"] = now + timedelta(minutes=15)
            update["$set"]["failed_logins"] = 0
        await db.users.update_one({"_id": user["_id"]}, update)
        await write_audit_log(
            db, actor=payload.username, action="login", target="self", result="failure", ip=ip
        )
        raise generic

    await db.users.update_one(
        {"_id": user["_id"]}, {"$set": {"failed_logins": 0, "locked_until": None}}
    )
    token = create_access_token(
        subject=str(user["username"]),
        role=str(user["role"]),
        secret=settings.jwt_secret,
        issuer=settings.jwt_issuer,
        audience=settings.jwt_audience,
        lifetime_hours=settings.jwt_lifetime_hours,
    )
    response.set_cookie(
        key=settings.cookie_name,
        value=token,
        httponly=True,
        samesite="strict",
        secure=settings.cookie_secure,
        max_age=settings.jwt_lifetime_hours * 3600,
        path="/",
    )
    await write_audit_log(
        db,
        actor=str(user["username"]),
        action="login",
        target="self",
        result="success",
        ip=ip,
    )
    return {"ok": True, "user": {"username": user["username"], "role": user["role"]}}


@router.post("/logout")
async def logout(
    request: Request,
    response: Response,
    settings: Settings = Depends(get_settings),
) -> dict[str, bool]:
    user = get_current_user_claims(request)
    response.delete_cookie(key=settings.cookie_name, path="/")
    if user:
        db = get_db(settings)
        ip = request.client.host if request.client else None
        await write_audit_log(
            db,
            actor=str(user.get("sub")),
            action="logout",
            target="self",
            result="success",
            ip=ip,
        )
    return {"ok": True}


@router.get("/me")
async def me(request: Request) -> dict[str, Any]:
    user = get_current_user_claims(request)
    if not user:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Not authenticated")
    return {"username": user["sub"], "role": user["role"]}
