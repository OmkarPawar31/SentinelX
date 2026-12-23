from __future__ import annotations

from datetime import UTC, datetime, timedelta
from typing import Any

import pytest

from sentinelx.config import get_settings
from sentinelx.correlation.correlator import Correlator, incident_id_for
from sentinelx.db.repositories import AlertRepository, IncidentRepository
from sentinelx.risk.scoring import RiskConfig

T0 = datetime(2026, 1, 1, 12, 0, tzinfo=UTC)
# Sentinel entity value used by the correlator ignore-list (not a bind address).
IGNORED_IP = "0.0.0.0"  # noqa: S104


def _correlator(fake_db: Any, window_seconds: int = 1800) -> Correlator:
    return Correlator(
        alerts=AlertRepository(fake_db),
        incidents=IncidentRepository(fake_db),
        risk_config=RiskConfig.from_settings(get_settings()),
        window_seconds=window_seconds,
    )


def _seed_alert(
    fake_db: Any,
    *,
    alert_id: str,
    dedup_key: str,
    user: str | None,
    source_ip: str | None,
    offset_minutes: int,
    tactic: str = "credential-access",
    technique: str = "T1110",
    risk: int = 65,
) -> dict[str, Any]:
    first = T0 + timedelta(minutes=offset_minutes)
    doc: dict[str, Any] = {
        "alert_id": alert_id,
        "rule_id": "SX-003",
        "rule_version": 1,
        "title": "test alert",
        "severity": "high",
        "confidence": "high",
        "status": "new",
        "verdict": None,
        "created_at": first,
        "first_event_at": first,
        "last_event_at": first + timedelta(seconds=10),
        "event_count": 6,
        "evidence_event_ids": [f"evt-{alert_id}"],
        "evidence_snapshot": [],
        "entities": {"user": user, "source_ip": source_ip, "hostname": "web-01"},
        "attack": [
            {
                "technique_id": technique,
                "tactic": tactic,
                "rationale": "test",
            }
        ],
        "incident_id": None,
        "dedup_key": dedup_key,
        "notes": [],
        "dataset_id": "ds-1",
        "risk": {"score": risk, "factors": []},
        "enrichment": {},
    }
    fake_db.alerts.seed(**doc)
    return doc


@pytest.mark.asyncio
async def test_zero_candidates_creates_deterministic_incident(fake_db: Any) -> None:
    correlator = _correlator(fake_db)
    alert = _seed_alert(
        fake_db, alert_id="a1", dedup_key="d1", user="alice", source_ip="8.8.8.8", offset_minutes=0
    )
    result = await correlator.assign(alert)

    assert result.created
    assert result.incident_id == incident_id_for("d1")
    incident = fake_db.incidents.docs[0]
    assert incident["alert_ids"] == ["a1"]
    assert incident["entities"] == {"users": ["alice"], "ips": ["8.8.8.8"]}
    assert incident["tactics"] == ["credential-access"]
    assert incident["title"] == "credential-access activity involving alice"
    assert incident["risk"]["score"] == 65
    assert fake_db.alerts.docs[0]["incident_id"] == result.incident_id


@pytest.mark.asyncio
async def test_one_candidate_attaches_to_open_incident(fake_db: Any) -> None:
    correlator = _correlator(fake_db)
    first = _seed_alert(
        fake_db, alert_id="a1", dedup_key="d1", user="alice", source_ip="8.8.8.8", offset_minutes=0
    )
    await correlator.assign(first)

    second = _seed_alert(
        fake_db, alert_id="a2", dedup_key="d2", user="alice", source_ip="9.9.9.9", offset_minutes=10
    )
    result = await correlator.assign(second)

    assert not result.created
    assert result.incident_id == incident_id_for("d1")
    assert len(fake_db.incidents.docs) == 1
    incident = fake_db.incidents.docs[0]
    assert incident["alert_ids"] == ["a1", "a2"]
    assert incident["entities"] == {"users": ["alice"], "ips": ["8.8.8.8", "9.9.9.9"]}


@pytest.mark.asyncio
async def test_several_candidates_merge_into_oldest(fake_db: Any) -> None:
    correlator = _correlator(fake_db)
    first = _seed_alert(
        fake_db, alert_id="a1", dedup_key="d1", user="alice", source_ip="8.8.8.8", offset_minutes=0
    )
    second = _seed_alert(
        fake_db, alert_id="a2", dedup_key="d2", user="bob", source_ip="9.9.9.9", offset_minutes=1
    )
    await correlator.assign(first)
    await correlator.assign(second)
    assert len(fake_db.incidents.docs) == 2

    joined = _seed_alert(
        fake_db, alert_id="a3", dedup_key="d3", user="alice", source_ip="9.9.9.9", offset_minutes=2
    )
    result = await correlator.assign(joined)

    primary_id = incident_id_for("d1")
    assert result.incident_id == primary_id
    assert not result.created
    assert len(fake_db.incidents.docs) == 2
    primary = next(doc for doc in fake_db.incidents.docs if doc["incident_id"] == primary_id)
    merged = next(
        doc for doc in fake_db.incidents.docs if doc["incident_id"] == incident_id_for("d2")
    )
    assert primary["alert_ids"] == ["a1", "a2", "a3"]
    assert merged["merged_into"] == primary_id
    assert {doc["incident_id"] for doc in fake_db.alerts.docs} == {primary_id}
    assert primary["entities"] == {
        "users": ["alice", "bob"],
        "ips": ["8.8.8.8", "9.9.9.9"],
    }


@pytest.mark.asyncio
async def test_alerts_outside_thirty_minutes_start_new_incident(fake_db: Any) -> None:
    correlator = _correlator(fake_db)
    first = _seed_alert(
        fake_db, alert_id="a1", dedup_key="d1", user="alice", source_ip="8.8.8.8", offset_minutes=0
    )
    late = _seed_alert(
        fake_db, alert_id="a2", dedup_key="d2", user="alice", source_ip="8.8.8.8", offset_minutes=31
    )
    await correlator.assign(first)
    result = await correlator.assign(late)

    assert result.created
    assert result.incident_id == incident_id_for("d2")
    assert len(fake_db.incidents.docs) == 2


@pytest.mark.asyncio
async def test_ignored_entities_do_not_merge(fake_db: Any) -> None:
    correlator = _correlator(fake_db)
    first = _seed_alert(
        fake_db,
        alert_id="a1",
        dedup_key="d1",
        user="SYSTEM",
        source_ip=IGNORED_IP,
        offset_minutes=0,
    )
    second = _seed_alert(
        fake_db,
        alert_id="a2",
        dedup_key="d2",
        user="SYSTEM",
        source_ip=IGNORED_IP,
        offset_minutes=1,
    )
    await correlator.assign(first)
    result = await correlator.assign(second)

    assert result.created
    assert len(fake_db.incidents.docs) == 2
    assert all(doc["alert_ids"] == [doc["alert_ids"][0]] for doc in fake_db.incidents.docs)


@pytest.mark.asyncio
async def test_redelivery_is_idempotent(fake_db: Any) -> None:
    correlator = _correlator(fake_db)
    alert = _seed_alert(
        fake_db, alert_id="a1", dedup_key="d1", user="alice", source_ip="8.8.8.8", offset_minutes=0
    )
    first = await correlator.assign(alert)
    second = await correlator.assign(alert)

    assert first.incident_id == second.incident_id
    assert len(fake_db.incidents.docs) == 1
    assert fake_db.incidents.docs[0]["alert_ids"] == ["a1"]


@pytest.mark.asyncio
async def test_interrupted_creation_recovers_to_one_incident(fake_db: Any) -> None:
    correlator = _correlator(fake_db)
    alert = _seed_alert(
        fake_db, alert_id="a1", dedup_key="d1", user="alice", source_ip="8.8.8.8", offset_minutes=0
    )
    incident_id = incident_id_for("d1")
    await fake_db.incidents.update_one(
        {"incident_id": incident_id},
        {
            "$setOnInsert": {
                "incident_id": incident_id,
                "title": "partial",
                "status": "open",
                "created_at": T0,
                "last_activity": T0,
                "alert_ids": [],
                "entities": {"users": ["alice"], "ips": ["8.8.8.8"]},
                "tactics": [],
                "techniques": [],
                "risk": {"score": 0, "factors": []},
                "merged_into": None,
                "notes": [],
            }
        },
        upsert=True,
    )

    result = await correlator.assign(alert)

    assert result.incident_id == incident_id
    assert not result.created
    assert len(fake_db.incidents.docs) == 1
    assert fake_db.incidents.docs[0]["alert_ids"] == ["a1"]
    assert fake_db.incidents.docs[0]["risk"]["score"] == 65
