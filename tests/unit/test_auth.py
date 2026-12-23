from __future__ import annotations

import pytest
from httpx import AsyncClient

CSRF = {"Origin": "http://127.0.0.1:3000", "X-Requested-With": "sentinelx"}


@pytest.mark.asyncio
async def test_health_no_auth(client: AsyncClient) -> None:
    r = await client.get("/api/v1/health")
    assert r.status_code == 200
    assert r.json() == {"status": "ok"}


@pytest.mark.asyncio
async def test_login_sets_cookie_and_me(client: AsyncClient) -> None:
    r = await client.post(
        "/api/v1/auth/login",
        json={"username": "admin", "password": "ChangeMeNow123!"},
        headers=CSRF,
    )
    assert r.status_code == 200
    assert r.json()["user"]["role"] == "admin"
    assert "sentinelx_session=" in r.headers.get("set-cookie", "")
    assert "HttpOnly" in r.headers.get("set-cookie", "")
    assert "samesite=strict" in r.headers.get("set-cookie", "").lower()

    me = await client.get("/api/v1/auth/me")
    assert me.status_code == 200
    assert me.json()["username"] == "admin"


@pytest.mark.asyncio
async def test_login_bad_password_generic_error(client: AsyncClient, fake_db) -> None:  # type: ignore[no-untyped-def]
    r = await client.post(
        "/api/v1/auth/login",
        json={"username": "admin", "password": "wrong-password-123"},
        headers=CSRF,
    )
    assert r.status_code == 401
    assert r.json() == {"detail": "Invalid credentials"}
    assert fake_db.audit_log.events[-1]["result"] == "failure"


@pytest.mark.asyncio
async def test_csrf_blocks_non_get_without_headers(client: AsyncClient) -> None:
    r = await client.post(
        "/api/v1/auth/login",
        json={"username": "admin", "password": "ChangeMeNow123!"},
    )
    assert r.status_code == 403
    assert r.json()["detail"] == "CSRF validation failed"


@pytest.mark.asyncio
async def test_logout_clears_session(client: AsyncClient) -> None:
    login = await client.post(
        "/api/v1/auth/login",
        json={"username": "admin", "password": "ChangeMeNow123!"},
        headers=CSRF,
    )
    assert login.status_code == 200
    out = await client.post("/api/v1/auth/logout", headers=CSRF)
    assert out.status_code == 200
    me = await client.get("/api/v1/auth/me")
    assert me.status_code == 401
