from __future__ import annotations

from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from httpx import AsyncClient

CSRF = {"Origin": "http://127.0.0.1:3000", "X-Requested-With": "sentinelx"}


async def _login(client: AsyncClient, fake_db: Any, role: str = "analyst") -> None:
    fake_db.users.docs["admin"]["role"] = role
    response = await client.post(
        "/api/v1/auth/login",
        json={"username": "admin", "password": "ChangeMeNow123!"},
        headers=CSRF,
    )
    assert response.status_code == 200


def _seed(fake_db: Any, **overrides: Any) -> dict[str, Any]:
    now = datetime.now(UTC)
    doc: dict[str, Any] = {
        "alert_id": "alert-1",
        "rule_id": "SX-001",
        "rule_version": 1,
        "title": "Brute-force authentication attempts",
        "severity": "medium",
        "confidence": "medium",
        "status": "new",
        "verdict": None,
        "created_at": now,
        "first_event_at": now,
        "last_event_at": now,
        "event_count": 8,
        "evidence_event_ids": ["evt-1"],
        "evidence_snapshot": [],
        "entities": {"user": "alice", "source_ip": "10.0.0.1", "hostname": "web-01"},
        "attack": [],
        "incident_id": None,
        "dedup_key": "dedup-1",
        "notes": [],
        "dataset_id": "ds-1",
    }
    doc.update(overrides)
    return fake_db.alerts.seed(**doc)


@pytest.mark.asyncio
async def test_alerts_require_authentication(client: AsyncClient) -> None:
    response = await client.get("/api/v1/alerts")
    assert response.status_code == 401


@pytest.mark.asyncio
async def test_list_filter_and_cursor(client: AsyncClient, fake_db: Any) -> None:
    now = datetime.now(UTC)
    _seed(fake_db, created_at=now - timedelta(minutes=1))
    _seed(
        fake_db,
        alert_id="alert-2",
        dedup_key="dedup-2",
        status="investigating",
        created_at=now,
    )
    await _login(client, fake_db, "viewer")

    response = await client.get("/api/v1/alerts")
    assert response.status_code == 200
    body = response.json()
    assert len(body["items"]) == 2
    assert body["items"][0]["alert_id"] == "alert-2"
    assert "_id" not in body["items"][0]
    assert body["next_cursor"] is None

    filtered = await client.get("/api/v1/alerts", params={"status": "investigating"})
    assert filtered.json()["items"][0]["alert_id"] == "alert-2"

    page = await client.get("/api/v1/alerts", params={"limit": 1})
    assert len(page.json()["items"]) == 1
    cursor = page.json()["next_cursor"]
    assert cursor
    second = await client.get("/api/v1/alerts", params={"limit": 1, "cursor": cursor})
    assert len(second.json()["items"]) == 1
    assert second.json()["items"][0]["alert_id"] != page.json()["items"][0]["alert_id"]

    bad = await client.get("/api/v1/alerts", params={"cursor": "not-a-cursor"})
    assert bad.status_code == 400


@pytest.mark.asyncio
async def test_alert_detail(client: AsyncClient, fake_db: Any) -> None:
    _seed(fake_db)
    await _login(client, fake_db, "viewer")

    found = await client.get("/api/v1/alerts/alert-1")
    assert found.status_code == 200
    assert found.json()["rule_id"] == "SX-001"

    missing = await client.get("/api/v1/alerts/missing")
    assert missing.status_code == 404


@pytest.mark.asyncio
async def test_patch_triage_flow_and_audit(client: AsyncClient, fake_db: Any) -> None:
    _seed(fake_db)
    await _login(client, fake_db, "analyst")

    updated = await client.patch(
        "/api/v1/alerts/alert-1", json={"status": "investigating"}, headers=CSRF
    )
    assert updated.status_code == 200
    assert updated.json()["status"] == "investigating"
    assert fake_db.audit_log.events[-1]["action"] == "alert_update"

    no_verdict = await client.patch(
        "/api/v1/alerts/alert-1", json={"status": "resolved"}, headers=CSRF
    )
    assert no_verdict.status_code == 400

    resolved = await client.patch(
        "/api/v1/alerts/alert-1",
        json={"status": "resolved", "verdict": "true_positive", "note": "confirmed"},
        headers=CSRF,
    )
    assert resolved.status_code == 200
    body = resolved.json()
    assert body["status"] == "resolved"
    assert body["verdict"] == "true_positive"
    assert body["notes"][-1]["text"] == "confirmed"
    assert body["notes"][-1]["author"] == "admin"

    empty = await client.patch("/api/v1/alerts/alert-1", json={}, headers=CSRF)
    assert empty.status_code == 400

    missing = await client.patch(
        "/api/v1/alerts/missing", json={"status": "new"}, headers=CSRF
    )
    assert missing.status_code == 404


@pytest.mark.asyncio
async def test_patch_requires_analyst_and_csrf(client: AsyncClient, fake_db: Any) -> None:
    _seed(fake_db)
    await _login(client, fake_db, "viewer")
    forbidden = await client.patch(
        "/api/v1/alerts/alert-1", json={"status": "new"}, headers=CSRF
    )
    assert forbidden.status_code == 403

    await _login(client, fake_db, "analyst")
    no_csrf = await client.patch("/api/v1/alerts/alert-1", json={"status": "new"})
    assert no_csrf.status_code == 403


@pytest.mark.asyncio
async def test_rules_are_read_only_and_available_to_all_roles(
    client: AsyncClient, fake_db: Any
) -> None:
    await _login(client, fake_db, "viewer")
    response = await client.get("/api/v1/rules")
    assert response.status_code == 200
    ids = {item["id"] for item in response.json()["items"]}
    assert {"SX-001", "SX-002", "SX-004"} <= ids

    detail = await client.get("/api/v1/rules/SX-001")
    assert detail.status_code == 200
    assert detail.json()["type"] == "threshold"

    missing = await client.get("/api/v1/rules/SX-999")
    assert missing.status_code == 404


@pytest.mark.asyncio
async def test_metrics_is_admin_only(client: AsyncClient, fake_db: Any) -> None:
    await _login(client, fake_db, "viewer")
    assert (await client.get("/api/v1/system/metrics")).status_code == 403

    await _login(client, fake_db, "admin")
    response = await client.get("/api/v1/system/metrics")
    assert response.status_code == 200
    body = response.json()
    assert {"parsed", "duplicates", "queue_depth", "alerts_created"} <= set(body)
