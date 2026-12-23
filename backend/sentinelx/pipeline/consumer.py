from __future__ import annotations

import logging

from sentinelx.detection.engine import DetectionEngine
from sentinelx.pipeline.processor import AlertHandler
from sentinelx.pipeline.queue import EventQueue

logger = logging.getLogger("sentinelx.pipeline")


class Consumer:
    """Single sequential background consumer (detect -> process alerts)."""

    def __init__(
        self,
        *,
        queue: EventQueue,
        engine: DetectionEngine,
        handler: AlertHandler,
    ) -> None:
        self._queue = queue
        self._engine = engine
        self._handler = handler

    async def run(self) -> None:
        while True:
            event = await self._queue.get()
            try:
                actions = self._engine.process(event)
                for alert in actions:
                    try:
                        await self._handler.process(alert)
                    except Exception:  # noqa: BLE001 - keep the sequential consumer alive
                        logger.exception("pipeline failed to process alert")
            except Exception:  # noqa: BLE001 - keep the single consumer alive
                logger.exception("pipeline failed to process event")
            finally:
                self._queue.task_done()
