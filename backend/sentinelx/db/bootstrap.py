from __future__ import annotations

import asyncio
from typing import Any

from pymongo import ASCENDING, DESCENDING, IndexModel
from pymongo.asynchronous.database import AsyncDatabase


async def _ensure_collection(
    db: AsyncDatabase[dict[str, object]], name: str, validator: dict[str, Any] | None = None
) -> None:
    existing = await db.list_collection_names()
    if name not in existing:
        if validator:
            await db.create_collection(name, validator=validator)
        else:
            await db.create_collection(name)
        return
    if validator:
        try:
            await db.command({"collMod": name, "validator": validator})
        except Exception as exc:
            # App user is readWrite-only per prompt; collMod may be unauthorized.
            # Validator is enforced at creation; treat authz failure as non-fatal.
            msg = str(exc)
            if "not authorized" in msg.lower() or "unauthorized" in msg.lower():
                return
            raise


def events_validator() -> dict[str, Any]:
    return {
        "$jsonSchema": {
            "bsonType": "object",
            "required": [
                "event_id",
                "timestamp",
                "ingested_at",
                "source",
                "hostname",
                "event_type",
                "dedup_hash",
            ],
            "properties": {
                "event_id": {"bsonType": "string"},
                "timestamp": {"bsonType": "date"},
                "ingested_at": {"bsonType": "date"},
                "source": {"bsonType": "string"},
                "hostname": {"bsonType": "string"},
                "event_type": {"bsonType": "string"},
                "dedup_hash": {"bsonType": "string"},
                "raw": {"bsonType": ["string", "null"]},
            },
        }
    }


def alerts_validator() -> dict[str, Any]:
    return {
        "$jsonSchema": {
            "bsonType": "object",
            "required": [
                "alert_id",
                "rule_id",
                "rule_version",
                "title",
                "severity",
                "status",
                "created_at",
                "dedup_key",
            ],
            "properties": {
                "alert_id": {"bsonType": "string"},
                "rule_id": {"bsonType": "string"},
                "rule_version": {"bsonType": "int"},
                "severity": {"bsonType": "string"},
                "status": {"bsonType": "string"},
                "created_at": {"bsonType": "date"},
                "dedup_key": {"bsonType": "string"},
            },
        }
    }


async def ensure_indexes(
    db: AsyncDatabase[dict[str, object]], *, event_retention_days: int
) -> None:
    await _ensure_collection(db, "events", events_validator())
    await _ensure_collection(db, "alerts", alerts_validator())
    for name in [
        "incidents",
        "users",
        "agents",
        "audit_log",
        "feed_indicators",
        "parse_failures",
        "eval_runs",
    ]:
        await _ensure_collection(db, name)

    await db.events.create_indexes(
        [
            IndexModel([("dedup_hash", ASCENDING)], unique=True, name="uniq_dedup_hash"),
            IndexModel([("user", ASCENDING), ("timestamp", ASCENDING)], name="user_ts"),
            IndexModel([("source_ip", ASCENDING), ("timestamp", ASCENDING)], name="source_ip_ts"),
            IndexModel([("event_type", ASCENDING), ("timestamp", ASCENDING)], name="event_type_ts"),
            IndexModel([("timestamp", ASCENDING)], name="timestamp"),
            IndexModel(
                [("ingested_at", ASCENDING)],
                name="ttl_ingested_at",
                expireAfterSeconds=event_retention_days * 86400,
            ),
        ]
    )
    await db.alerts.create_indexes(
        [
            IndexModel([("dedup_key", ASCENDING)], unique=True, name="uniq_dedup_key"),
            IndexModel([("alert_id", ASCENDING)], unique=True, name="uniq_alert_id"),
            IndexModel(
                [("status", ASCENDING), ("created_at", DESCENDING)], name="status_created_at"
            ),
            IndexModel([("created_at", DESCENDING)], name="created_at"),
            IndexModel([("rule_id", ASCENDING)], name="rule_id"),
            IndexModel([("entities.source_ip", ASCENDING)], name="entity_source_ip"),
            IndexModel([("entities.user", ASCENDING)], name="entity_user"),
            IndexModel([("incident_id", ASCENDING)], name="incident_id"),
        ]
    )
    await db.incidents.create_indexes(
        [
            IndexModel([("status", ASCENDING), ("risk.score", DESCENDING)], name="status_risk"),
            IndexModel([("last_activity", DESCENDING)], name="last_activity"),
            IndexModel([("entities.ips", ASCENDING)], name="entities_ips"),
            IndexModel([("entities.users", ASCENDING)], name="entities_users"),
            IndexModel([("alert_ids", ASCENDING)], name="alert_ids"),
            IndexModel([("merged_into", ASCENDING)], name="merged_into"),
        ]
    )
    await db.users.create_indexes(
        [IndexModel([("username", ASCENDING)], unique=True, name="uniq_username")]
    )
    await db.agents.create_indexes(
        [
            IndexModel([("agent_id", ASCENDING)], unique=True, name="uniq_agent_id"),
            IndexModel([("key_hash", ASCENDING)], unique=True, name="uniq_key_hash"),
        ]
    )
    await db.audit_log.create_indexes(
        [
            IndexModel([("actor", ASCENDING), ("ts", DESCENDING)], name="actor_ts"),
            IndexModel([("action", ASCENDING), ("ts", DESCENDING)], name="action_ts"),
        ]
    )
    await db.feed_indicators.create_indexes(
        [
            IndexModel(
                [("type", ASCENDING), ("value", ASCENDING), ("source", ASCENDING)],
                unique=True,
                name="uniq_indicator",
            )
        ]
    )
    await db.parse_failures.create_indexes(
        [IndexModel([("ts", ASCENDING)], name="ttl_parse_failures", expireAfterSeconds=7 * 86400)]
    )
    await db.eval_runs.create_indexes(
        [IndexModel([("run_id", ASCENDING)], unique=True, name="uniq_run_id")]
    )


async def bootstrap(db: AsyncDatabase[dict[str, object]], *, event_retention_days: int) -> None:
    await ensure_indexes(db, event_retention_days=event_retention_days)


async def _main() -> None:
    from sentinelx.config import get_settings
    from sentinelx.db.client import close_client, get_db

    settings = get_settings()
    db = get_db(settings)
    await bootstrap(db, event_retention_days=settings.event_retention_days)
    await close_client()
    print("bootstrap: ok")


if __name__ == "__main__":
    asyncio.run(_main())
