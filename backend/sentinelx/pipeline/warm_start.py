from __future__ import annotations

from collections.abc import AsyncIterator
from datetime import datetime, timedelta
from typing import Any, Protocol

from sentinelx.detection.engine import DetectionEngine
from sentinelx.pipeline.processor import AlertHandler


class EventSource(Protocol):
    async def latest_timestamp(self) -> datetime | None: ...

    def iter_since(self, cutoff: datetime) -> AsyncIterator[dict[str, Any]]: ...


async def run_warm_start(
    *,
    engine: DetectionEngine,
    events: EventSource,
    handler: AlertHandler,
) -> int:
    """Replay recent stored events through the engine before consuming.

    Alerts are upserted on their deterministic dedup key and evidence counts are
    absolute, so replaying an overlap is idempotent. Returns the event count.
    """
    latest = await events.latest_timestamp()
    if latest is None:
        return 0
    cutoff = latest - timedelta(seconds=engine.longest_window_seconds)
    processed = 0
    async for event in events.iter_since(cutoff):
        for alert in engine.process(event):
            await handler.process(alert)
        processed += 1
    return processed
