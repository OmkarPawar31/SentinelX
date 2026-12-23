from __future__ import annotations

import pytest
from httpx import AsyncClient

# M0 route matrix (will expand as routes are added per milestone).
# (method, path, role, expected, needs_csrf)
ROUTES = [
    ("GET", "/api/v1/health", None, 200, False),
    ("GET", "/api/v1/auth/me", None, 401, False),
    ("GET", "/api/v1/auth/me", "viewer", 200, False),
    ("GET", "/api/v1/auth/me", "analyst", 200, False),
    ("GET", "/api/v1/auth/me", "admin", 200, False),
    ("POST", "/api/v1/auth/logout", None, 403, False),  # CSRF missing
    ("POST", "/api/v1/auth/logout", "viewer", 403, False),  # CSRF missing
    ("POST", "/api/v1/auth/logout", "viewer", 200, True),
    ("GET", "/api/v1/alerts", "viewer", 200, False),
    ("GET", "/api/v1/events", "viewer", 200, False),
    ("GET", "/api/v1/incidents", "viewer", 200, False),
    ("GET", "/api/v1/rules", "viewer", 200, False),
    ("GET", "/api/v1/stats/overview", "viewer", 200, False),
    ("GET", "/api/v1/stats/overview", "analyst", 200, False),
    ("GET", "/api/v1/eval/runs", "viewer", 200, False),
    ("GET", "/api/v1/system/metrics", "viewer", 403, False),
    ("GET", "/api/v1/system/metrics", "admin", 200, False),
]
CSRF = {"Origin": "http://127.0.0.1:3000", "X-Requested-With": "sentinelx"}


@pytest.mark.asyncio
@pytest.mark.parametrize("method,path,role,expected,needs_csrf", ROUTES)
async def test_route_role_matrix(
    client: AsyncClient,
    fake_db,  # type: ignore[no-untyped-def]
    method: str,
    path: str,
    role: str | None,
    expected: int,
    needs_csrf: bool,
) -> None:
    headers = dict(CSRF) if needs_csrf else {}
    if role:
        fake_db.users.docs["admin"]["role"] = role
        login = await client.post(
            "/api/v1/auth/login",
            json={"username": "admin", "password": "ChangeMeNow123!"},
            headers=CSRF,
        )
        assert login.status_code == 200
    r = await client.request(method, path, headers=headers)
    assert r.status_code == expected
