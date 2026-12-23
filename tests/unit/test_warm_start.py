from __future__ import annotations

from collections.abc import AsyncIterator
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest

from sentinelx.detection.engine import DetectionEngine
from sentinelx.detection.models import Rule
from sentinelx.pipeline.metrics import Metrics
from sentinelx.pipeline.warm_start import run_warm_start

T0 = datetime(2026, 1, 1, 12, 0, tzinfo=UTC)


def _rule() -> Rule:
    return Rule.model_validate(
        {
            "id": "SX-001",
            "version": 1,
            "title": "Test brute force",
            "type": "threshold",
            "severity": "medium",
            "match": {"event_type": "authentication_failure"},
            "group_by": ["source_ip", "user"],
            "window": "5m",
            "threshold": 8,
            "suppress": "5m",
        }
    )


def _event(index: int) -> dict[str, Any]:
    return {
        "event_id": f"evt-{index}",
        "timestamp": T0 + timedelta(seconds=index),
        "event_type": "authentication_failure",
        "user": "alice",
        "source_ip": "10.0.0.1",
        "hostname": "web-01",
        "dataset_id": "ds-1",
    }


class Source:
    def __init__(self, docs: list[dict[str, Any]]) -> None:
        self.docs = docs
        self.cutoff: datetime | None = None

    async def latest_timestamp(self) -> datetime | None:
        stamps = [doc["timestamp"] for doc in self.docs]
        return max(stamps) if stamps else None

    def iter_since(self, cutoff: datetime) -> AsyncIterator[dict[str, Any]]:
        self.cutoff = cutoff

        async def _gen() -> AsyncIterator[dict[str, Any]]:
            for doc in self.docs:
                if doc["timestamp"] >= cutoff:
                    yield doc

        return _gen()


class Sink:
    def __init__(self) -> None:
        self.docs: dict[str, dict[str, Any]] = {}

    async def upsert(self, alert: dict[str, Any]) -> bool:
        key = str(alert["dedup_key"])
        created = key not in self.docs
        self.docs[key] = alert
        return created


class Handler:
    def __init__(self, sink: Sink, metrics: Metrics) -> None:
        self.sink = sink
        self.metrics = metrics

    async def process(self, alert: dict[str, Any]) -> None:
        if await self.sink.upsert(alert):
            self.metrics.alerts_created += 1


@pytest.mark.asyncio
async def test_warm_start_replays_longest_window_and_is_idempotent() -> None:
    docs = [_event(index) for index in range(8)]
    source = Source(docs)
    sink = Sink()
    metrics = Metrics()
    handler = Handler(sink, metrics)

    processed = await run_warm_start(
        engine=DetectionEngine([_rule()]),
        events=source,
        handler=handler,
    )
    assert processed == 8
    assert source.cutoff == docs[-1]["timestamp"] - timedelta(seconds=300)
    assert len(sink.docs) == 1
    assert metrics.alerts_created == 1

    replayed = await run_warm_start(
        engine=DetectionEngine([_rule()]),
        events=source,
        handler=handler,
    )
    assert replayed == 8
    assert len(sink.docs) == 1
    assert metrics.alerts_created == 1


@pytest.mark.asyncio
async def test_warm_start_with_empty_store_is_noop() -> None:
    metrics = Metrics()
    processed = await run_warm_start(
        engine=DetectionEngine([_rule()]),
        events=Source([]),
        handler=Handler(Sink(), metrics),
    )
    assert processed == 0
    assert metrics.alerts_created == 0
