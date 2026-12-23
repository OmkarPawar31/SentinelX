from __future__ import annotations

import os
import re
import sys
from collections.abc import AsyncGenerator
from datetime import UTC, datetime
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
import pytest_asyncio
from bson import ObjectId
from httpx import ASGITransport, AsyncClient
from pymongo.errors import BulkWriteError

# Configure env before importing app modules.
os.environ.setdefault("APP_ENV", "test")
os.environ.setdefault("MONGO_URI", "mongodb://localhost:27017/sentinelx_test")
os.environ.setdefault("MONGO_DB", "sentinelx_test")
os.environ.setdefault("JWT_SECRET", "test-secret-0123456789abcdef0123456789abcdef")
os.environ.setdefault("CORS_ORIGIN", "http://127.0.0.1:3000")
os.environ.setdefault("COOKIE_SECURE", "false")
os.environ.setdefault("LOG_DEFAULT_YEAR", str(datetime.now(UTC).year))

# Make the package importable both from the repo layout (backend/sentinelx) and
# from the container layout (/app/sentinelx), independent of the ini file.
_REPO_ROOT = Path(__file__).resolve().parents[1]
for _candidate in (_REPO_ROOT, _REPO_ROOT / "backend"):
    if _candidate.is_dir() and str(_candidate) not in sys.path:
        sys.path.insert(0, str(_candidate))

from sentinelx.api.main import create_app  # noqa: E402
from sentinelx.security.passwords import hash_password  # noqa: E402


class FakeUsers:
    def __init__(self) -> None:
        self.docs: dict[str, dict[str, Any]] = {}

    async def find_one(self, filt: dict[str, Any]) -> dict[str, Any] | None:
        username = filt.get("username")
        if username is None:
            return None
        doc = self.docs.get(str(username))
        return dict(doc) if doc else None

    async def update_one(self, filt: dict[str, Any], update: dict[str, Any]) -> None:
        # supports _id or username
        target = None
        if "_id" in filt:
            for doc in self.docs.values():
                if doc.get("_id") == filt["_id"]:
                    target = doc
                    break
        elif "username" in filt:
            target = self.docs.get(str(filt["username"]))
        if target is None:
            return
        for k, v in update.get("$set", {}).items():
            target[k] = v

    async def insert_one(self, doc: dict[str, Any]) -> None:
        d = dict(doc)
        d.setdefault("_id", f"id-{d['username']}")
        self.docs[str(d["username"])] = d


class FakeAuditLog:
    def __init__(self) -> None:
        self.events: list[dict[str, Any]] = []

    async def insert_one(self, doc: dict[str, Any]) -> None:
        self.events.append(dict(doc))


class FakeAgents:
    def __init__(self) -> None:
        self.docs: dict[str, dict[str, Any]] = {}

    async def find_one(self, filt: dict[str, Any]) -> dict[str, Any] | None:
        agent = self.docs.get(str(filt.get("agent_id")))
        return dict(agent) if agent else None

    async def update_one(self, filt: dict[str, Any], update: dict[str, Any]) -> None:
        for agent in self.docs.values():
            if agent.get("_id") == filt.get("_id"):
                agent.update(update.get("$set", {}))
                return


class FakeEvents:
    """Enforces the unique dedup_hash index like MongoDB's insert_many(ordered=False)."""

    def __init__(self) -> None:
        self.docs: list[dict[str, Any]] = []
        self._seen: set[str] = set()

    async def insert_many(
        self, docs: list[dict[str, Any]], *, ordered: bool = True
    ) -> SimpleNamespace:
        inserted_ids: list[str] = []
        write_errors: list[dict[str, Any]] = []
        for index, doc in enumerate(docs):
            dedup_hash = str(doc["dedup_hash"])
            if dedup_hash in self._seen:
                write_errors.append(
                    {"index": index, "code": 11000, "errmsg": "duplicate key dedup_hash"}
                )
                continue
            self._seen.add(dedup_hash)
            stored = dict(doc)
            stored.setdefault("_id", ObjectId())
            self.docs.append(stored)
            inserted_ids.append(str(doc["event_id"]))
        if write_errors:
            raise BulkWriteError(
                {"writeErrors": write_errors, "nInserted": len(inserted_ids)}
            )
        return SimpleNamespace(inserted_ids=inserted_ids)

    async def latest_timestamp(self) -> datetime | None:
        stamps = [doc["timestamp"] for doc in self.docs if doc.get("timestamp")]
        return max(stamps) if stamps else None

    def iter_since(self, cutoff: datetime) -> Any:
        async def _gen() -> AsyncGenerator[dict[str, Any], None]:
            for doc in self.docs:
                stamp = doc.get("timestamp")
                if isinstance(stamp, datetime) and stamp >= cutoff:
                    yield dict(doc)

        return _gen()

    def find(self, query: dict[str, Any]) -> FakeCursor:
        return FakeCursor([dict(doc) for doc in self.docs if _match_query(doc, query)])


def _get_path(doc: dict[str, Any], key: str) -> Any:
    current: Any = doc
    for part in key.split("."):
        if not isinstance(current, dict):
            return None
        current = current.get(part)
    return current


def _match_query(doc: dict[str, Any], query: dict[str, Any]) -> bool:
    for key, condition in query.items():
        if key == "$or":
            if not any(_match_query(doc, part) for part in condition):
                return False
            continue
        if key == "$and":
            if not all(_match_query(doc, part) for part in condition):
                return False
            continue
        value = _get_path(doc, key)
        if isinstance(condition, dict):
            if "$regex" in condition:
                pattern = condition["$regex"]
                found = (
                    pattern.search(str(value))
                    if isinstance(pattern, re.Pattern)
                    else re.search(str(pattern), str(value), re.IGNORECASE)
                )
                if value is None or found is None:
                    return False
            if "$gte" in condition and not (value is not None and value >= condition["$gte"]):
                return False
            if "$gt" in condition and not (value is not None and value > condition["$gt"]):
                return False
            if "$lte" in condition and not (value is not None and value <= condition["$lte"]):
                return False
            if "$lt" in condition and not (value is not None and value < condition["$lt"]):
                return False
            if "$in" in condition:
                options = condition["$in"]
                if isinstance(value, list):
                    if not any(item in options for item in value):
                        return False
                elif value not in options:
                    return False
        elif isinstance(value, list):
            if condition not in value:
                return False
        elif value != condition:
            return False
    return True


class FakeCursor:
    def __init__(self, docs: list[dict[str, Any]]) -> None:
        self._docs = docs

    def sort(self, keys: Any) -> FakeCursor:
        for key, direction in reversed(keys):
            self._docs.sort(
                key=lambda doc: _get_path(doc, key), reverse=direction < 0
            )
        return self

    def limit(self, count: int) -> FakeCursor:
        self._docs = self._docs[:count]
        return self

    def __aiter__(self) -> FakeCursor:
        self._iter = iter(self._docs)
        return self

    async def __anext__(self) -> dict[str, Any]:
        try:
            return next(self._iter)
        except StopIteration as exc:
            raise StopAsyncIteration from exc


class FakeAlerts:
    def __init__(self) -> None:
        self.docs: list[dict[str, Any]] = []

    def seed(self, **fields: Any) -> dict[str, Any]:
        doc = {"_id": ObjectId(), **fields}
        self.docs.append(doc)
        return doc

    async def update_one(
        self, filt: dict[str, Any], update: dict[str, Any], upsert: bool = False
    ) -> SimpleNamespace:
        if "dedup_key" in filt:
            doc = next((d for d in self.docs if d.get("dedup_key") == filt["dedup_key"]), None)
            if doc is not None:
                doc.update(update.get("$set", {}))
                return SimpleNamespace(upserted_id=None, matched_count=1, modified_count=1)
            if not upsert:
                return SimpleNamespace(upserted_id=None, matched_count=0, modified_count=0)
            new_doc: dict[str, Any] = {"_id": ObjectId(), "dedup_key": filt["dedup_key"]}
            new_doc.update(update.get("$setOnInsert", {}))
            new_doc.update(update.get("$set", {}))
            self.docs.append(new_doc)
            return SimpleNamespace(upserted_id=new_doc["_id"], matched_count=0, modified_count=0)
        doc = next((d for d in self.docs if d.get("alert_id") == filt.get("alert_id")), None)
        if doc is None:
            return SimpleNamespace(upserted_id=None, matched_count=0, modified_count=0)
        doc.update(update.get("$set", {}))
        for key, value in update.get("$push", {}).items():
            doc.setdefault(key, []).append(value)
        return SimpleNamespace(upserted_id=None, matched_count=1, modified_count=1)

    async def update_many(
        self, filt: dict[str, Any], update: dict[str, Any]
    ) -> SimpleNamespace:
        matched = 0
        for doc in self.docs:
            if _match_query(doc, filt):
                matched += 1
                doc.update(update.get("$set", {}))
                for key, value in update.get("$push", {}).items():
                    doc.setdefault(key, []).append(value)
        return SimpleNamespace(matched_count=matched, modified_count=matched)

    async def find_one(
        self, filt: dict[str, Any], sort: Any = None, projection: Any = None
    ) -> dict[str, Any] | None:
        for doc in self.docs:
            if _match_query(doc, filt):
                return dict(doc)
        return None

    def find(self, query: dict[str, Any]) -> FakeCursor:
        return FakeCursor([dict(doc) for doc in self.docs if _match_query(doc, query)])


class FakeParseFailures:
    def __init__(self) -> None:
        self.docs: list[dict[str, Any]] = []

    async def insert_one(self, doc: dict[str, Any]) -> None:
        self.docs.append(dict(doc))


class FakeFeedIndicators:
    def __init__(self) -> None:
        self.docs: list[dict[str, Any]] = []

    def find(self, query: dict[str, Any]) -> FakeCursor:
        return FakeCursor([dict(doc) for doc in self.docs if _match_query(doc, query)])


def _apply_update(doc: dict[str, Any], update: dict[str, Any]) -> None:
    for key, value in update.get("$setOnInsert", {}).items():
        doc.setdefault(key, value)
    doc.update(update.get("$set", {}))
    for key, value in update.get("$push", {}).items():
        doc.setdefault(key, []).append(value)
    for key, value in update.get("$addToSet", {}).items():
        current = doc.setdefault(key, [])
        if isinstance(value, dict) and "$each" in value:
            for item in value["$each"]:
                if item not in current:
                    current.append(item)
        elif value not in current:
            current.append(value)


class FakeIncidents:
    def __init__(self) -> None:
        self.docs: list[dict[str, Any]] = []

    def seed(self, **fields: Any) -> dict[str, Any]:
        doc = {"_id": ObjectId(), **fields}
        self.docs.append(doc)
        return doc

    async def update_one(
        self, filt: dict[str, Any], update: dict[str, Any], upsert: bool = False
    ) -> SimpleNamespace:
        doc = next((item for item in self.docs if _match_query(item, filt)), None)
        if doc is not None:
            _apply_update(doc, update)
            return SimpleNamespace(upserted_id=None, matched_count=1, modified_count=1)
        if not upsert:
            return SimpleNamespace(upserted_id=None, matched_count=0, modified_count=0)
        new_doc: dict[str, Any] = {"_id": ObjectId(), **filt}
        _apply_update(new_doc, update)
        self.docs.append(new_doc)
        return SimpleNamespace(upserted_id=new_doc["_id"], matched_count=0, modified_count=0)

    async def find_one(
        self, filt: dict[str, Any], sort: Any = None, projection: Any = None
    ) -> dict[str, Any] | None:
        for doc in self.docs:
            if _match_query(doc, filt):
                return dict(doc)
        return None

    def find(self, query: dict[str, Any]) -> FakeCursor:
        return FakeCursor([dict(doc) for doc in self.docs if _match_query(doc, query)])


class FakeEvalRuns:
    def __init__(self) -> None:
        self.docs: list[dict[str, Any]] = []

    def seed(self, **fields: Any) -> dict[str, Any]:
        doc = {"generated_at": datetime.now(UTC), **fields}
        self.docs.append(doc)
        return doc

    async def find_one(
        self, filt: dict[str, Any], sort: Any = None, projection: Any = None
    ) -> dict[str, Any] | None:
        matching = [dict(doc) for doc in self.docs if _match_query(doc, filt)]
        if sort:
            for key, direction in reversed(sort):
                matching.sort(key=lambda doc: _get_path(doc, key), reverse=direction < 0)
        return matching[0] if matching else None

    def find(self, query: dict[str, Any]) -> FakeCursor:
        return FakeCursor([dict(doc) for doc in self.docs if _match_query(doc, query)])


class FakeDB:
    def __init__(self) -> None:
        self.users = FakeUsers()
        self.audit_log = FakeAuditLog()
        self.agents = FakeAgents()
        self.events = FakeEvents()
        self.parse_failures = FakeParseFailures()
        self.alerts = FakeAlerts()
        self.incidents = FakeIncidents()
        self.feed_indicators = FakeFeedIndicators()
        self.eval_runs = FakeEvalRuns()


@pytest.fixture()
def fake_db() -> FakeDB:
    db = FakeDB()
    db.users.docs["admin"] = {
        "_id": "u1",
        "username": "admin",
        "password_hash": hash_password("ChangeMeNow123!"),
        "role": "admin",
        "active": True,
        "failed_logins": 0,
        "locked_until": None,
    }
    return db


@pytest.fixture()
def app(fake_db: FakeDB, monkeypatch: pytest.MonkeyPatch) -> Any:
    application = create_app()

    def _get_db(_settings: Any) -> FakeDB:
        return fake_db

    monkeypatch.setattr("sentinelx.api.routes.auth.get_db", _get_db)
    monkeypatch.setattr("sentinelx.api.routes.ingest.get_db", _get_db)
    monkeypatch.setattr("sentinelx.api.routes.alerts.get_db", _get_db)
    monkeypatch.setattr("sentinelx.api.routes.events.get_db", _get_db)
    monkeypatch.setattr("sentinelx.api.routes.incidents.get_db", _get_db)
    monkeypatch.setattr("sentinelx.api.routes.stats.get_db", _get_db)
    monkeypatch.setattr("sentinelx.api.routes.eval.get_db", _get_db)
    # reset in-memory login limiter between tests
    monkeypatch.setattr("sentinelx.api.routes.auth._login_limiter", None)
    return application


@pytest_asyncio.fixture()
async def client(app: Any) -> AsyncGenerator[AsyncClient, None]:
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://testserver") as c:
        yield c
