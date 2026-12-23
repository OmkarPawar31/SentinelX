from __future__ import annotations

from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from bson import ObjectId
from httpx import AsyncClient

CSRF = {"Origin": "http://127.0.0.1:3000", "X-Requested-With": "sentinelx"}


async def _login(client: AsyncClient, fake_db: Any, role: str) -> None:
    fake_db.users.docs["admin"]["role"] = role
    response = await client.post(
        "/api/v1/auth/login",
        json={"username": "admin", "password": "ChangeMeNow123!"},
        headers=CSRF,
    )
    assert response.status_code == 200


def _seed_events(fake_db: Any, now: datetime) -> None:
    for index in range(3):
        fake_db.events.docs.append(
            {
                "_id": ObjectId(),
                "event_id": f"evt-{index + 1}",
                "timestamp": now - timedelta(minutes=2 - index),
                "event_type": "auth_failure" if index < 2 else "auth_success",
                "source": "linux_auth",
                "host": "host-1" if index != 1 else "host-2",
                "username": f"user-{index}",
                "message": f"login attempt {index}",
                "raw": f"raw line {index}",
                "raw_json": {"event_id": index},
            }
        )


@pytest.mark.asyncio
async def test_events_require_authentication(client: AsyncClient) -> None:
    response = await client.get("/api/v1/events")
    assert response.status_code == 401


@pytest.mark.asyncio
async def test_events_list_filters_cursor_and_raw_access(
    client: AsyncClient, fake_db: Any
) -> None:
    now = datetime.now(UTC)
    _seed_events(fake_db, now)
    await _login(client, fake_db, "viewer")

    response = await client.get("/api/v1/events")
    assert response.status_code == 200
    body = response.json()
    assert [item["event_id"] for item in body["items"]] == ["evt-3", "evt-2", "evt-1"]
    assert "_id" not in body["items"][0]
    assert "raw" not in body["items"][0]
    assert "raw_json" not in body["items"][0]

    filtered = await client.get(
        "/api/v1/events",
        params={"event_type": "auth_failure", "source": "linux_auth", "host": "host-2"},
    )
    assert [item["event_id"] for item in filtered.json()["items"]] == ["evt-2"]

    searched = await client.get("/api/v1/events", params={"q": "login attempt 1"})
    assert [item["event_id"] for item in searched.json()["items"]] == ["evt-2"]

    window = await client.get(
        "/api/v1/events",
        params={
            "start": (now - timedelta(minutes=1)).isoformat(),
            "end": now.isoformat(),
        },
    )
    assert [item["event_id"] for item in window.json()["items"]] == ["evt-3", "evt-2"]

    page = await client.get("/api/v1/events", params={"limit": 1})
    cursor = page.json()["next_cursor"]
    assert cursor
    second = await client.get("/api/v1/events", params={"limit": 1, "cursor": cursor})
    assert second.json()["items"][0]["event_id"] == "evt-2"

    await _login(client, fake_db, "analyst")
    detailed = await client.get("/api/v1/events", params={"q": "raw line 0"})
    assert detailed.json()["items"][0]["raw"] == "raw line 0"


@pytest.mark.asyncio
async def test_events_rejects_bad_query_parameters(
    client: AsyncClient, fake_db: Any
) -> None:
    await _login(client, fake_db, "viewer")
    assert (await client.get("/api/v1/events", params={"cursor": "bad"})).status_code == 400
    assert (await client.get("/api/v1/events", params={"start": "not-a-date"})).status_code == 400
    now = datetime.now(UTC)
    response = await client.get(
        "/api/v1/events",
        params={"start": now.isoformat(), "end": (now - timedelta(minutes=1)).isoformat()},
    )
    assert response.status_code == 400
