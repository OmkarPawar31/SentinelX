from __future__ import annotations

from pymongo import AsyncMongoClient
from pymongo.asynchronous.database import AsyncDatabase

from sentinelx.config import Settings

_client: AsyncMongoClient[dict[str, object]] | None = None


def get_client(settings: Settings) -> AsyncMongoClient[dict[str, object]]:
    global _client
    if _client is None:
        _client = AsyncMongoClient(settings.mongo_uri, tz_aware=True)
    return _client


def get_db(settings: Settings) -> AsyncDatabase[dict[str, object]]:
    return get_client(settings)[settings.mongo_db]


async def close_client() -> None:
    global _client
    if _client is not None:
        await _client.close()
        _client = None
