from __future__ import annotations

import asyncio
from typing import Any


class EventQueue:
    """Bounded asyncio queue wrapper used between ingest and the consumer."""

    def __init__(self, maxsize: int) -> None:
        self._queue: asyncio.Queue[dict[str, Any]] = asyncio.Queue(maxsize=maxsize)

    @property
    def maxsize(self) -> int:
        return self._queue.maxsize

    @property
    def depth(self) -> int:
        return self._queue.qsize()

    def has_capacity(self, batch_size: int) -> bool:
        return self._queue.qsize() + batch_size <= self._queue.maxsize

    def put_nowait(self, event: dict[str, Any]) -> None:
        self._queue.put_nowait(event)

    async def get(self) -> dict[str, Any]:
        return await self._queue.get()

    def task_done(self) -> None:
        self._queue.task_done()
