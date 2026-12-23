from __future__ import annotations

import hashlib
from typing import Any

import pytest
from httpx import AsyncClient

from sentinelx.pipeline.queue import EventQueue

AGENT_ID = "agent-test"
AGENT_KEY = "test-agent-key-0123456789abcdef"
GOOD_LINE = (
    "Dec 10 07:07:38 lab sshd[24206]: Accepted password for fztu "
    "from 113.118.187.34 port 31938 ssh2"
)
FAIL_LINE = (
    "Dec 10 06:55:06 lab sshd[24200]: Failed password for invalid user webmaster "
    "from 173.234.31.186 port 38926 ssh2"
)


def _register_agent(fake_db: Any) -> None:
    fake_db.agents.docs[AGENT_ID] = {
        "_id": "agent-1",
        "agent_id": AGENT_ID,
        "name": "test agent",
        "key_hash": hashlib.sha256(AGENT_KEY.encode("utf-8")).hexdigest(),
        "active": True,
    }


def _payload(lines: list[str]) -> dict[str, Any]:
    return {
        "agent_id": AGENT_ID,
        "source": "linux_auth",
        "hostname": "lab",
        "dataset_id": "ds-test",
        "events": [{"line": line} for line in lines],
    }


@pytest.mark.asyncio
async def test_ingest_enqueues_inserted_events_and_updates_metrics(
    client: AsyncClient, app: Any, fake_db: Any
) -> None:
    _register_agent(fake_db)
    headers = {"X-Agent-Key": AGENT_KEY}
    payload = _payload([FAIL_LINE, GOOD_LINE])

    first = await client.post("/api/v1/ingest/events", json=payload, headers=headers)
    assert first.status_code == 200
    assert app.state.queue.depth == 2
    assert app.state.metrics.parsed == 2

    second = await client.post("/api/v1/ingest/events", json=payload, headers=headers)
    assert second.status_code == 200
    assert app.state.queue.depth == 2
    assert app.state.metrics.duplicates == 2


@pytest.mark.asyncio
async def test_full_queue_returns_429_before_insert(
    client: AsyncClient, app: Any, fake_db: Any
) -> None:
    _register_agent(fake_db)
    queue = EventQueue(maxsize=1)
    queue.put_nowait({"event_id": "already-queued"})
    app.state.queue = queue

    response = await client.post(
        "/api/v1/ingest/events",
        json=_payload([GOOD_LINE]),
        headers={"X-Agent-Key": AGENT_KEY},
    )
    assert response.status_code == 429
    assert fake_db.events.docs == []
