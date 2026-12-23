from __future__ import annotations

from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from httpx import AsyncClient

CSRF = {"Origin": "http://127.0.0.1:3000", "X-Requested-With": "sentinelx"}


async def _login(client: AsyncClient, fake_db: Any, role: str = "viewer") -> None:
    fake_db.users.docs["admin"]["role"] = role
    response = await client.post(
        "/api/v1/auth/login",
        json={"username": "admin", "password": "ChangeMeNow123!"},
        headers=CSRF,
    )
    assert response.status_code == 200


def _seed_event(fake_db: Any, event_id: str, timestamp: datetime) -> None:
    fake_db.events.docs.append(
        {"event_id": event_id, "timestamp": timestamp, "event_type": "authentication_failure"}
    )


def _seed_alert(fake_db: Any, alert_id: str, **overrides: Any) -> None:
    now = datetime.now(UTC)
    doc: dict[str, Any] = {
        "alert_id": alert_id,
        "rule_id": "SX-001",
        "rule_version": 1,
        "title": "t",
        "severity": "medium",
        "confidence": "medium",
        "status": "new",
        "verdict": None,
        "created_at": now - timedelta(hours=1),
        "first_event_at": now - timedelta(hours=1),
        "last_event_at": now - timedelta(hours=1),
        "event_count": 8,
        "evidence_event_ids": [],
        "evidence_snapshot": [],
        "entities": {"user": "alice", "source_ip": "10.0.0.1", "hostname": "web-01"},
        "attack": [{"technique_id": "T1110.001", "tactic": "credential-access"}],
        "incident_id": None,
        "dedup_key": f"dedup-{alert_id}",
        "notes": [],
        "dataset_id": "ds-1",
    }
    doc.update(overrides)
    fake_db.alerts.seed(**doc)


@pytest.mark.asyncio
async def test_stats_require_authentication(client: AsyncClient) -> None:
    assert (await client.get("/api/v1/stats/overview")).status_code == 401


@pytest.mark.asyncio
async def test_overview_aggregates_window(client: AsyncClient, fake_db: Any) -> None:
    now = datetime.now(UTC)
    _seed_event(fake_db, "e1", now - timedelta(hours=2))
    _seed_event(fake_db, "e2", now - timedelta(hours=1))
    _seed_event(fake_db, "old", now - timedelta(hours=48))

    _seed_alert(fake_db, "a1", status="new", severity="high")
    _seed_alert(
        fake_db,
        "a2",
        status="investigating",
        severity="medium",
        entities={"user": "bob", "source_ip": "10.0.0.1", "hostname": "web-02"},
        attack=[{"technique_id": "T1110", "tactic": "credential-access"}],
    )
    _seed_alert(
        fake_db,
        "a3",
        status="resolved",
        severity="low",
        entities={"user": "carol", "source_ip": "10.0.0.9", "hostname": "web-03"},
        attack=[],
    )

    fake_db.incidents.seed(
        incident_id="i-open",
        status="open",
        merged_into=None,
        risk={"score": 70, "factors": []},
    )
    fake_db.incidents.seed(
        incident_id="i-closed",
        status="closed",
        merged_into=None,
        risk={"score": 20, "factors": []},
    )
    fake_db.incidents.seed(
        incident_id="i-merged",
        status="open",
        merged_into="i-open",
        risk={"score": 90, "factors": []},
    )

    await _login(client, fake_db, "viewer")
    response = await client.get("/api/v1/stats/overview", params={"hours": 24})
    assert response.status_code == 200
    body = response.json()

    assert body["events"]["in_window"] == 2
    assert all(item["count"] >= 1 for item in body["events"]["per_hour"])

    assert body["alerts"]["open"] == 2
    assert body["alerts"]["in_window"] == 3
    assert body["alerts"]["severity"]["high"] == 1
    assert body["alerts"]["severity"]["medium"] == 1
    assert body["alerts"]["severity"]["low"] == 1

    assert body["incidents"]["open"] == 1
    assert body["top_source_ips"][0] == {"source_ip": "10.0.0.1", "count": 2}
    assert body["top_tactics"][0] == {"tactic": "credential-access", "count": 2}


@pytest.mark.asyncio
async def test_overview_validates_window(client: AsyncClient, fake_db: Any) -> None:
    await _login(client, fake_db, "viewer")
    assert (await client.get("/api/v1/stats/overview", params={"hours": 0})).status_code == 422
    assert (await client.get("/api/v1/stats/overview", params={"hours": 999})).status_code == 422
