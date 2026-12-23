from __future__ import annotations

import hashlib
from typing import Any

import pytest
from httpx import AsyncClient

AGENT_ID = "agent-test"
AGENT_KEY = "test-agent-key-0123456789abcdef"

FAIL_LINE = (
    "Dec 10 06:55:06 lab sshd[24200]: Failed password for invalid user webmaster "
    "from 173.234.31.186 port 38926 ssh2"
)
GOOD_LINE = (
    "Dec 10 07:07:38 lab sshd[24206]: Accepted password for fztu "
    "from 113.118.187.34 port 31938 ssh2"
)


def _register_agent(fake_db: Any, *, active: bool = True) -> None:
    fake_db.agents.docs[AGENT_ID] = {
        "_id": "agent-1",
        "agent_id": AGENT_ID,
        "name": "test agent",
        "key_hash": hashlib.sha256(AGENT_KEY.encode("utf-8")).hexdigest(),
        "active": active,
    }


def _payload(events: list[dict[str, Any]], *, dataset_id: str = "ds-test") -> dict[str, Any]:
    return {
        "agent_id": AGENT_ID,
        "source": "linux_auth",
        "hostname": "lab",
        "dataset_id": dataset_id,
        "events": events,
    }


@pytest.mark.asyncio
async def test_replay_twice_stores_no_extra_events(
    client: AsyncClient, fake_db: Any
) -> None:
    _register_agent(fake_db)
    payload = _payload([{"line": FAIL_LINE}, {"line": GOOD_LINE}])
    headers = {"X-Agent-Key": AGENT_KEY}

    first = await client.post("/api/v1/ingest/events", json=payload, headers=headers)
    assert first.status_code == 200
    body = first.json()
    assert body["received"] == 2
    assert body["inserted"] == 2
    assert body["duplicates"] == 0

    second = await client.post("/api/v1/ingest/events", json=payload, headers=headers)
    assert second.status_code == 200
    body = second.json()
    assert body["inserted"] == 0
    assert body["duplicates"] == 2

    assert len(fake_db.events.docs) == 2


@pytest.mark.asyncio
async def test_parse_failure_is_recorded(client: AsyncClient, fake_db: Any) -> None:
    _register_agent(fake_db)
    unparseable = "Dec 10 07:09:00 lab sshd[3001]: Connection closed by 1.2.3.4"
    payload = _payload([{"line": unparseable}, {"line": GOOD_LINE}])

    r = await client.post(
        "/api/v1/ingest/events", json=payload, headers={"X-Agent-Key": AGENT_KEY}
    )
    assert r.status_code == 200
    body = r.json()
    assert body["inserted"] == 1
    assert body["parse_failures"] == 1
    assert len(fake_db.parse_failures.docs) == 1
    assert fake_db.parse_failures.docs[0]["reason"] == "parse_failed"
    assert fake_db.parse_failures.docs[0]["line"].startswith("Dec 10 07:09:00")


@pytest.mark.asyncio
async def test_invalid_agent_key_is_rejected_and_audited(
    client: AsyncClient, fake_db: Any
) -> None:
    _register_agent(fake_db)
    r = await client.post(
        "/api/v1/ingest/events",
        json=_payload([{"line": GOOD_LINE}]),
        headers={"X-Agent-Key": "wrong-key"},
    )
    assert r.status_code == 401
    assert fake_db.events.docs == []
    assert fake_db.audit_log.events[-1]["action"] == "agent_auth"
    assert fake_db.audit_log.events[-1]["result"] == "failure"


@pytest.mark.asyncio
async def test_inactive_agent_is_rejected(client: AsyncClient, fake_db: Any) -> None:
    _register_agent(fake_db, active=False)
    r = await client.post(
        "/api/v1/ingest/events",
        json=_payload([{"line": GOOD_LINE}]),
        headers={"X-Agent-Key": AGENT_KEY},
    )
    assert r.status_code == 401
    assert fake_db.events.docs == []
