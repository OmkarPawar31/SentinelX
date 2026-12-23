from __future__ import annotations

from collections.abc import Callable
from typing import Any

from fastapi import HTTPException, Request, status

from sentinelx.security.tokens import decode_access_token


def require_roles(*roles: str) -> Callable[..., Any]:
    async def dependency(request: Request) -> dict[str, Any]:
        user = getattr(request.state, "user", None)
        if not user:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED, detail="Not authenticated"
            )
        if roles and user.get("role") not in roles:
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Forbidden")
        return user if isinstance(user, dict) else {}

    return dependency


def get_current_user_claims(request: Request) -> dict[str, Any] | None:
    user = getattr(request.state, "user", None)
    if isinstance(user, dict):
        return user if isinstance(user, dict) else {}
    return None


def authenticate_request(
    request: Request, *, secret: str, issuer: str, audience: str, cookie_name: str
) -> dict[str, Any] | None:
    token = request.cookies.get(cookie_name)
    if not token:
        return None
    try:
        return decode_access_token(token=token, secret=secret, issuer=issuer, audience=audience)
    except Exception:
        return None
