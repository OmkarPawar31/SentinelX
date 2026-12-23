from __future__ import annotations

import hashlib
import json as _json
from datetime import UTC, datetime, timedelta
from typing import Any, cast

from fastapi import APIRouter, Depends, Header, HTTPException, Request, status
from pymongo.errors import BulkWriteError

from sentinelx.collectors.base import ParseContext
from sentinelx.collectors.registry import get_parser
from sentinelx.config import Settings, get_settings
from sentinelx.db.client import get_db
from sentinelx.normalisation.models import IngestRequest

router = APIRouter(prefix="/ingest", tags=["ingest"])


def _hash_agent_key(raw: str) -> str:
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


async def _authenticate_agent(*, db: Any, agent_id: str, raw_key: str) -> dict[str, Any]:
    agent = await db.agents.find_one({"agent_id": agent_id})
    if not agent or not agent.get("active", False):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid agent credentials"
        )
    if not isinstance(agent.get("key_hash"), str) or agent["key_hash"] != _hash_agent_key(raw_key):
        await db.audit_log.insert_one(
            {
                "ts": datetime.now(UTC),
                "actor": agent_id,
                "action": "agent_auth",
                "target": "ingest",
                "result": "failure",
                "ip": None,
            }
        )
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid agent credentials"
        )
    await db.agents.update_one(
        {"_id": agent["_id"]}, {"$set": {"last_used_at": datetime.now(UTC)}}
    )
    return cast(dict[str, Any], agent)


@router.post("/events")
async def ingest_events(
    payload: IngestRequest,
    request: Request,
    settings: Settings = Depends(get_settings),
    x_agent_key: str | None = Header(default=None, alias="X-Agent-Key"),
) -> dict[str, Any]:
    content_length = request.headers.get("content-length")
    if content_length and int(content_length) > 1_000_000:
        raise HTTPException(
            status_code=status.HTTP_413_CONTENT_TOO_LARGE, detail="Payload too large"
        )
    if not x_agent_key:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Missing agent key")
    db = get_db(settings)
    agent = await _authenticate_agent(db=db, agent_id=payload.agent_id, raw_key=x_agent_key)

    parser = get_parser(payload.source)
    if parser is None:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Unsupported source")

    ctx = ParseContext(
        source=payload.source,
        hostname=payload.hostname,
        default_tz=settings.log_default_tz,
        default_year=settings.log_default_year,
        dataset_id=payload.dataset_id,
    )

    docs: list[dict[str, Any]] = []
    parse_failures = 0
    now = datetime.now(UTC)
    for item in payload.events:
        raw_obj = item.model_dump(by_alias=True)
        if item.json_payload is not None:
            raw_obj["raw_json"] = _json.dumps(item.json_payload, ensure_ascii=False)[:8192]
        try:
            parsed = parser.parse(raw_obj, ctx)
        except Exception:
            parsed = None
        if parsed is None:
            parse_failures += 1
            line = item.line if isinstance(item.line, str) else ""
            if not line and item.json_payload is not None:
                line = _json.dumps(item.json_payload, ensure_ascii=False)
            await db.parse_failures.insert_one(
                {
                    "ts": now,
                    "source": payload.source,
                    "hostname": payload.hostname,
                    "reason": "parse_failed",
                    "line": line[:1024],
                }
            )
            continue
        if parsed.timestamp > (now + timedelta(hours=24)):
            parse_failures += 1
            await db.parse_failures.insert_one(
                {
                    "ts": now,
                    "source": payload.source,
                    "hostname": payload.hostname,
                    "reason": "future_timestamp",
                    "line": (parsed.raw or "")[:1024],
                }
            )
            continue
        docs.append(parsed.model_dump())

    inserted = 0
    duplicates = 0
    inserted_docs = docs
    if docs:
        queue = request.app.state.queue
        if not queue.has_capacity(len(docs)):
            raise HTTPException(
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                detail="Ingest queue is full; retry later",
            )
        try:
            result = await db.events.insert_many(docs, ordered=False)
            inserted = len(result.inserted_ids)
            inserted_docs = docs
        except BulkWriteError as bwe:
            write_errors = bwe.details.get("writeErrors", [])
            dup_errors = [e for e in write_errors if e.get("code") == 11000]
            other_errors = [e for e in write_errors if e.get("code") != 11000]
            if other_errors:
                raise
            inserted = int(bwe.details.get("nInserted", 0))
            duplicates = len(dup_errors)
            failed = {int(e["index"]) for e in dup_errors if "index" in e}
            inserted_docs = [doc for index, doc in enumerate(docs) if index not in failed]
        for doc in inserted_docs:
            queue.put_nowait(doc)

    metrics = request.app.state.metrics
    metrics.parsed += len(docs)
    metrics.parse_failures += parse_failures
    metrics.duplicates += duplicates

    return {
        "ok": True,
        "agent_id": agent["agent_id"],
        "received": len(payload.events),
        "inserted": inserted,
        "duplicates": duplicates,
        "parse_failures": parse_failures,
    }
