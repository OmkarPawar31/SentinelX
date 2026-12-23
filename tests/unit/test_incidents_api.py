from __future__ import annotations

from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from httpx import AsyncClient

CSRF = {"Origin": "http://127.0.0.1:3000", "X-Requested-With": "sentinelx"}
T0 = datetime(2026, 1, 1, 12, 0, tzinfo=UTC)


async def _login(client: AsyncClient, fake_db: Any, role: str = "analyst") -> None:
    fake_db.users.docs["admin"]["role"] = role
    response = await client.post(
        "/api/v1/auth/login",
        json={"username": "admin", "password": "ChangeMeNow123!"},
        headers=CSRF,
    )
    assert response.status_code == 200


def _seed_incident(fake_db: Any, **overrides: Any) -> dict[str, Any]:
    doc: dict[str, Any] = {
        "incident_id": "inc-1",
        "title": "credential-access activity involving alice",
        "status": "open",
        "created_at": T0,
        "last_activity": T0 + timedelta(minutes=10),
        "alert_ids": ["alert-1"],
        "entities": {"users": ["alice"], "ips": ["8.8.8.8"]},
        "tactics": ["credential-access"],
        "techniques": ["T1110"],
        "risk": {"score": 65, "factors": []},
        "merged_into": None,
        "notes": [],
    }
    doc.update(overrides)
    return fake_db.incidents.seed(**doc)


def _seed_alert(fake_db: Any, **overrides: Any) -> dict[str, Any]:
    doc: dict[str, Any] = {
        "alert_id": "alert-1",
        "rule_id": "SX-003",
        "rule_version": 1,
        "title": "Successful login after repeated failures",
        "severity": "high",
        "confidence": "high",
        "status": "new",
        "verdict": None,
        "created_at": T0,
        "first_event_at": T0,
        "last_event_at": T0 + timedelta(minutes=1),
        "event_count": 6,
        "evidence_event_ids": ["evt-1"],
        "evidence_snapshot": [],
        "entities": {"user": "alice", "source_ip": "8.8.8.8", "hostname": "web-01"},
        "attack": [],
        "incident_id": "inc-1",
        "dedup_key": "dedup-1",
        "notes": [],
        "dataset_id": "ds-1",
    }
    doc.update(overrides)
    return fake_db.alerts.seed(**doc)


@pytest.mark.asyncio
async def test_incidents_require_authentication(client: AsyncClient) -> None:
    assert (await client.get("/api/v1/incidents")).status_code == 401


@pytest.mark.asyncio
async def test_list_sorted_by_risk_filters_and_cursor(
    client: AsyncClient, fake_db: Any
) -> None:
    _seed_incident(fake_db, incident_id="low", risk={"score": 40, "factors": []})
    _seed_incident(
        fake_db,
        incident_id="high",
        status="investigating",
        risk={"score": 90, "factors": []},
    )
    _seed_incident(
        fake_db,
        incident_id="merged",
        merged_into="high",
        risk={"score": 100, "factors": []},
    )
    await _login(client, fake_db, "viewer")

    response = await client.get("/api/v1/incidents")
    assert response.status_code == 200
    body = response.json()
    assert [item["incident_id"] for item in body["items"]] == ["high", "low"]
    assert "_id" not in body["items"][0]

    filtered = await client.get("/api/v1/incidents", params={"status": "investigating"})
    assert [item["incident_id"] for item in filtered.json()["items"]] == ["high"]

    page = await client.get("/api/v1/incidents", params={"limit": 1})
    assert page.json()["items"][0]["incident_id"] == "high"
    cursor = page.json()["next_cursor"]
    assert cursor
    second = await client.get("/api/v1/incidents", params={"limit": 1, "cursor": cursor})
    assert second.json()["items"][0]["incident_id"] == "low"

    bad = await client.get("/api/v1/incidents", params={"cursor": "bad"})
    assert bad.status_code == 400


@pytest.mark.asyncio
async def test_detail_follows_merged_into(client: AsyncClient, fake_db: Any) -> None:
    _seed_incident(fake_db, incident_id="primary")
    _seed_incident(fake_db, incident_id="merged", merged_into="primary")
    await _login(client, fake_db, "viewer")

    response = await client.get("/api/v1/incidents/merged")
    assert response.status_code == 200
    assert response.json()["incident_id"] == "primary"

    missing = await client.get("/api/v1/incidents/missing")
    assert missing.status_code == 404


@pytest.mark.asyncio
async def test_timeline_merges_live_events_and_snapshots(
    client: AsyncClient, fake_db: Any
) -> None:
    _seed_incident(fake_db, alert_ids=["alert-1", "alert-2"])
    _seed_alert(fake_db, alert_id="alert-1", evidence_event_ids=["evt-1"])
    _seed_alert(
        fake_db,
        alert_id="alert-2",
        dedup_key="dedup-2",
        first_event_at=T0 + timedelta(minutes=5),
        last_event_at=T0 + timedelta(minutes=6),
        evidence_event_ids=["evt-2"],
        evidence_snapshot=[
            {
                "event_id": "evt-2",
                "timestamp": (T0 + timedelta(minutes=5)).isoformat().replace("+00:00", "Z"),
                "event_type": "process_created",
                "user": "alice",
                "raw": "snapshot raw",
            }
        ],
    )
    fake_db.events.docs.append(
        {
            "event_id": "evt-1",
            "timestamp": T0,
            "event_type": "authentication_success",
            "user": "alice",
            "raw": "live raw",
        }
    )
    await _login(client, fake_db, "viewer")

    response = await client.get("/api/v1/incidents/inc-1/timeline")
    assert response.status_code == 200
    items = response.json()["items"]
    assert [item["kind"] for item in items] == ["event", "alert", "event", "alert"]
    assert items[0]["event"]["event_id"] == "evt-1"
    assert "raw" not in items[0]["event"]
    assert items[2]["event"]["event_id"] == "evt-2"

    await _login(client, fake_db, "analyst")
    analyst = await client.get("/api/v1/incidents/inc-1/timeline")
    first_event = analyst.json()["items"][0]["event"]
    assert first_event["raw"] == "live raw"


@pytest.mark.asyncio
async def test_timeline_pagination(client: AsyncClient, fake_db: Any) -> None:
    _seed_incident(fake_db, alert_ids=["alert-1", "alert-2"])
    _seed_alert(fake_db, alert_id="alert-1", evidence_event_ids=["evt-1"])
    _seed_alert(
        fake_db,
        alert_id="alert-2",
        dedup_key="dedup-2",
        first_event_at=T0 + timedelta(minutes=5),
        evidence_event_ids=["evt-2"],
    )
    fake_db.events.docs.extend(
        [
            {"event_id": "evt-1", "timestamp": T0, "event_type": "authentication_success"},
            {
                "event_id": "evt-2",
                "timestamp": T0 + timedelta(minutes=5),
                "event_type": "process_created",
            },
        ]
    )
    await _login(client, fake_db, "viewer")

    first = await client.get("/api/v1/incidents/inc-1/timeline", params={"limit": 2})
    assert len(first.json()["items"]) == 2
    cursor = first.json()["next_cursor"]
    assert cursor
    second = await client.get(
        "/api/v1/incidents/inc-1/timeline", params={"limit": 2, "cursor": cursor}
    )
    assert len(second.json()["items"]) == 2
    assert second.json()["items"][0]["timestamp"] != first.json()["items"][0]["timestamp"]


@pytest.mark.asyncio
async def test_patch_close_requires_note_and_audits(
    client: AsyncClient, fake_db: Any
) -> None:
    _seed_incident(fake_db)
    await _login(client, fake_db, "viewer")
    forbidden = await client.patch(
        "/api/v1/incidents/inc-1", json={"status": "investigating"}, headers=CSRF
    )
    assert forbidden.status_code == 403

    await _login(client, fake_db, "analyst")
    no_note = await client.patch(
        "/api/v1/incidents/inc-1", json={"status": "closed"}, headers=CSRF
    )
    assert no_note.status_code == 400

    closed = await client.patch(
        "/api/v1/incidents/inc-1",
        json={"status": "closed", "note": "contained"},
        headers=CSRF,
    )
    assert closed.status_code == 200
    body = closed.json()
    assert body["status"] == "closed"
    assert body["notes"][-1]["text"] == "contained"
    assert body["notes"][-1]["author"] == "admin"
    assert fake_db.audit_log.events[-1]["action"] == "incident_update"

    empty = await client.patch("/api/v1/incidents/inc-1", json={}, headers=CSRF)
    assert empty.status_code == 400

    null_status = await client.patch(
        "/api/v1/incidents/inc-1", json={"status": None}, headers=CSRF
    )
    assert null_status.status_code == 400

    missing = await client.patch(
        "/api/v1/incidents/missing", json={"status": "investigating"}, headers=CSRF
    )
    assert missing.status_code == 404
