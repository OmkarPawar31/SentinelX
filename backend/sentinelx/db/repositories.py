from __future__ import annotations

import base64
import re
from collections import Counter
from collections.abc import AsyncIterator, Sequence
from datetime import UTC, datetime
from typing import Any

from bson import ObjectId
from pymongo.asynchronous.database import AsyncDatabase

_ALERT_IMMUTABLE = (
    "alert_id",
    "rule_id",
    "rule_version",
    "title",
    "severity",
    "confidence",
    "status",
    "verdict",
    "created_at",
    "first_event_at",
    "attack",
    "entities",
    "dataset_id",
    "incident_id",
    "notes",
    "enrichment",
)
_ALERT_MUTABLE = (
    "last_event_at",
    "event_count",
    "evidence_event_ids",
    "evidence_snapshot",
    "risk",
)


def _ensure_utc(value: datetime) -> datetime:
    if value.tzinfo is None:
        return value.replace(tzinfo=UTC)
    return value.astimezone(UTC)


def encode_cursor(created_at: datetime, object_id: ObjectId) -> str:
    raw = f"{_ensure_utc(created_at).isoformat()}|{object_id}"
    return base64.urlsafe_b64encode(raw.encode("utf-8")).decode("ascii")


def decode_cursor(cursor: str) -> tuple[datetime, ObjectId]:
    try:
        raw = base64.urlsafe_b64decode(cursor.encode("ascii")).decode("utf-8")
        timestamp, object_id = raw.split("|", 1)
        return _ensure_utc(datetime.fromisoformat(timestamp)), ObjectId(object_id)
    except (ValueError, UnicodeDecodeError) as exc:
        raise ValueError("invalid cursor") from exc


def encode_score_cursor(score: int, object_id: ObjectId) -> str:
    raw = f"{score}|{object_id}"
    return base64.urlsafe_b64encode(raw.encode("utf-8")).decode("ascii")


def decode_score_cursor(cursor: str) -> tuple[int, ObjectId]:
    try:
        raw = base64.urlsafe_b64decode(cursor.encode("ascii")).decode("utf-8")
        score, object_id = raw.split("|", 1)
        return int(score), ObjectId(object_id)
    except (ValueError, UnicodeDecodeError) as exc:
        raise ValueError("invalid cursor") from exc


class EventRepository:
    def __init__(self, db: AsyncDatabase[dict[str, object]]) -> None:
        self._col = db.events

    async def latest_timestamp(self) -> datetime | None:
        doc = await self._col.find_one({}, sort=[("timestamp", -1)], projection={"timestamp": 1})
        if not doc:
            return None
        value = doc.get("timestamp")
        return _ensure_utc(value) if isinstance(value, datetime) else None

    async def iter_since(self, cutoff: datetime) -> AsyncIterator[dict[str, Any]]:
        cursor = self._col.find({"timestamp": {"$gte": cutoff}}).sort(
            [("timestamp", 1), ("_id", 1)]
        )
        async for doc in cursor:
            doc.pop("_id", None)
            yield doc

    async def get_many_by_event_ids(
        self, event_ids: Sequence[str]
    ) -> list[dict[str, Any]]:
        if not event_ids:
            return []
        unique_ids = list(dict.fromkeys(event_ids))
        cursor = self._col.find({"event_id": {"$in": unique_ids}})
        docs: list[dict[str, Any]] = []
        async for doc in cursor:
            doc.pop("_id", None)
            docs.append(doc)
        return docs

    async def list_page(
        self,
        *,
        event_type: str | None,
        source: str | None,
        host: str | None,
        query: str | None,
        start: datetime | None,
        end: datetime | None,
        limit: int,
        after: tuple[datetime, ObjectId] | None,
    ) -> tuple[list[dict[str, Any]], str | None]:
        criteria: dict[str, Any] = {}
        alternatives: list[list[dict[str, Any]]] = []
        if event_type:
            criteria["event_type"] = event_type
        if source:
            criteria["source"] = source
        if host:
            criteria["host"] = host
        if query:
            pattern = re.compile(re.escape(query), re.IGNORECASE)
            alternatives.append(
                [
                    {"username": {"$regex": pattern}},
                    {"message": {"$regex": pattern}},
                    {"process": {"$regex": pattern}},
                    {"raw": {"$regex": pattern}},
                ]
            )
        if start or end:
            window: dict[str, Any] = {}
            if start:
                window["$gte"] = start
            if end:
                window["$lte"] = end
            criteria["timestamp"] = window
        if after is not None:
            timestamp, object_id = after
            alternatives.append(
                [
                    {"timestamp": {"$lt": timestamp}},
                    {"timestamp": timestamp, "_id": {"$lt": object_id}},
                ]
            )
        if len(alternatives) == 1:
            criteria["$or"] = alternatives[0]
        elif alternatives:
            criteria["$and"] = [{"$or": part} for part in alternatives]
        cursor = self._col.find(criteria).sort([("timestamp", -1), ("_id", -1)]).limit(limit + 1)
        docs = [dict(doc) async for doc in cursor]
        has_more = len(docs) > limit
        page = docs[:limit]
        next_cursor = None
        if has_more and page:
            last_ts = page[-1].get("timestamp")
            last_id = page[-1].get("_id")
            if isinstance(last_ts, datetime) and isinstance(last_id, (ObjectId, str)):
                next_cursor = encode_cursor(last_ts, ObjectId(last_id))
        return page, next_cursor


class AlertRepository:
    def __init__(self, db: AsyncDatabase[dict[str, object]]) -> None:
        self._col = db.alerts

    async def upsert(self, alert: dict[str, Any]) -> bool:
        immutable = {key: alert[key] for key in _ALERT_IMMUTABLE if key in alert}
        mutable = {key: alert[key] for key in _ALERT_MUTABLE if key in alert}
        result = await self._col.update_one(
            {"dedup_key": alert["dedup_key"]},
            {"$setOnInsert": immutable, "$set": mutable},
            upsert=True,
        )
        return result.upserted_id is not None

    async def get_by_alert_id(self, alert_id: str) -> dict[str, Any] | None:
        return await self._col.find_one({"alert_id": alert_id})

    async def get_many_by_alert_ids(
        self, alert_ids: Sequence[str]
    ) -> list[dict[str, Any]]:
        if not alert_ids:
            return []
        unique_ids = list(dict.fromkeys(alert_ids))
        cursor = self._col.find({"alert_id": {"$in": unique_ids}})
        return [doc async for doc in cursor]

    async def set_incident(self, alert_id: str, incident_id: str) -> None:
        await self._col.update_one(
            {"alert_id": alert_id}, {"$set": {"incident_id": incident_id}}
        )

    async def set_incident_for_alerts(
        self, alert_ids: Sequence[str], incident_id: str
    ) -> None:
        if not alert_ids:
            return
        await self._col.update_many(
            {"alert_id": {"$in": list(dict.fromkeys(alert_ids))}},
            {"$set": {"incident_id": incident_id}},
        )

    async def list_page(
        self,
        *,
        status: str | None,
        severity: str | None,
        rule_id: str | None,
        start: datetime | None,
        end: datetime | None,
        limit: int,
        after: tuple[datetime, ObjectId] | None,
    ) -> tuple[list[dict[str, Any]], str | None]:
        query: dict[str, Any] = {}
        if status:
            query["status"] = status
        if severity:
            query["severity"] = severity
        if rule_id:
            query["rule_id"] = rule_id
        if start or end:
            window: dict[str, Any] = {}
            if start:
                window["$gte"] = start
            if end:
                window["$lte"] = end
            query["created_at"] = window
        if after is not None:
            created_at, object_id = after
            query["$or"] = [
                {"created_at": {"$lt": created_at}},
                {"created_at": created_at, "_id": {"$lt": object_id}},
            ]
        cursor = self._col.find(query).sort([("created_at", -1), ("_id", -1)]).limit(limit + 1)
        docs = [doc async for doc in cursor]
        has_more = len(docs) > limit
        docs = docs[:limit]
        next_cursor = None
        if has_more and docs:
            doc_created_at = docs[-1].get("created_at")
            doc_id = docs[-1].get("_id")
            if isinstance(doc_created_at, datetime) and isinstance(doc_id, ObjectId):
                next_cursor = encode_cursor(doc_created_at, doc_id)
        return docs, next_cursor

    async def apply_patch(
        self,
        alert_id: str,
        *,
        fields: dict[str, Any],
        note: dict[str, Any] | None,
    ) -> dict[str, Any] | None:
        update: dict[str, Any] = {}
        if fields:
            update["$set"] = fields
        if note is not None:
            update["$push"] = {"notes": note}
        if not update:
            return await self.get_by_alert_id(alert_id)
        result = await self._col.update_one({"alert_id": alert_id}, update)
        if result.matched_count == 0:
            return None
        return await self.get_by_alert_id(alert_id)


class FeedRepository:
    def __init__(self, db: AsyncDatabase[dict[str, object]]) -> None:
        self._col = db.feed_indicators

    async def lookup_ip(self, value: str) -> list[dict[str, str]]:
        cursor = self._col.find({"type": "ip", "value": value}).sort([("source", 1)])
        matches: list[dict[str, str]] = []
        async for doc in cursor:
            source = doc.get("source")
            indicator_type = doc.get("type")
            if isinstance(source, str) and isinstance(indicator_type, str):
                matches.append({"source": source, "type": indicator_type})
        return matches


class IncidentRepository:
    def __init__(self, db: AsyncDatabase[dict[str, object]]) -> None:
        self._col = db.incidents

    async def get(self, incident_id: str) -> dict[str, Any] | None:
        return await self._col.find_one({"incident_id": incident_id})

    async def get_primary(self, incident_id: str) -> dict[str, Any] | None:
        current = incident_id
        seen: set[str] = set()
        doc: dict[str, Any] | None = None
        while current not in seen:
            seen.add(current)
            doc = await self.get(current)
            if doc is None:
                return None
            merged_into = doc.get("merged_into")
            if not isinstance(merged_into, str) or not merged_into:
                return doc
            current = merged_into
        return doc

    async def find_by_alert(self, alert_id: str) -> dict[str, Any] | None:
        return await self._col.find_one({"alert_ids": alert_id})

    async def find_candidates(
        self,
        *,
        users: Sequence[str],
        ips: Sequence[str],
        cutoff: datetime,
    ) -> list[dict[str, Any]]:
        clauses: list[dict[str, Any]] = []
        if users:
            clauses.append({"entities.users": {"$in": list(users)}})
        if ips:
            clauses.append({"entities.ips": {"$in": list(ips)}})
        if not clauses:
            return []
        query: dict[str, Any] = {
            "status": "open",
            "merged_into": None,
            "last_activity": {"$gte": cutoff},
            "$or": clauses,
        }
        cursor = self._col.find(query).sort([("created_at", 1), ("incident_id", 1)])
        return [doc async for doc in cursor]

    async def ensure(
        self, incident_id: str, defaults: dict[str, Any]
    ) -> tuple[dict[str, Any], bool]:
        result = await self._col.update_one(
            {"incident_id": incident_id},
            {"$setOnInsert": defaults},
            upsert=True,
        )
        doc = await self.get(incident_id)
        created = result.upserted_id is not None
        return doc or {"incident_id": incident_id, **defaults}, created

    async def add_alerts(self, incident_id: str, alert_ids: Sequence[str]) -> None:
        if not alert_ids:
            return
        unique_ids = sorted(set(alert_ids))
        await self._col.update_one(
            {"incident_id": incident_id},
            {"$addToSet": {"alert_ids": {"$each": unique_ids}}},
        )

    async def set_merged_into(self, incident_id: str, primary_id: str) -> None:
        await self._col.update_one(
            {"incident_id": incident_id}, {"$set": {"merged_into": primary_id}}
        )

    async def update_fields(self, incident_id: str, fields: dict[str, Any]) -> None:
        if not fields:
            return
        await self._col.update_one({"incident_id": incident_id}, {"$set": fields})

    async def apply_patch(
        self,
        incident_id: str,
        *,
        fields: dict[str, Any],
        note: dict[str, Any] | None,
    ) -> dict[str, Any] | None:
        update: dict[str, Any] = {}
        if fields:
            update["$set"] = fields
        if note is not None:
            update["$push"] = {"notes": note}
        if update:
            await self._col.update_one({"incident_id": incident_id}, update)
        return await self.get(incident_id)

    async def list_page(
        self,
        *,
        status: str | None,
        limit: int,
        after: tuple[int, ObjectId] | None,
    ) -> tuple[list[dict[str, Any]], str | None]:
        query: dict[str, Any] = {"merged_into": None}
        if status:
            query["status"] = status
        if after is not None:
            score, object_id = after
            query["$or"] = [
                {"risk.score": {"$lt": score}},
                {"risk.score": score, "_id": {"$lt": object_id}},
            ]
        cursor = self._col.find(query).sort([("risk.score", -1), ("_id", -1)]).limit(limit + 1)
        docs = [doc async for doc in cursor]
        has_more = len(docs) > limit
        docs = docs[:limit]
        next_cursor = None
        if has_more and docs:
            doc_score = docs[-1].get("risk", {})
            doc_id = docs[-1].get("_id")
            score_value = doc_score.get("score") if isinstance(doc_score, dict) else None
            if isinstance(score_value, int) and isinstance(doc_id, ObjectId):
                next_cursor = encode_score_cursor(score_value, doc_id)
        return docs, next_cursor


class EvalRepository:
    def __init__(self, db: AsyncDatabase[dict[str, object]]) -> None:
        self._col = db.eval_runs

    async def latest_by_kind(self, kinds: Sequence[str]) -> dict[str, dict[str, Any]]:
        result: dict[str, dict[str, Any]] = {}
        for kind in kinds:
            doc = await self._col.find_one({"kind": kind}, sort=[("generated_at", -1)])
            if doc is not None:
                result[kind] = doc
        return result

    async def list_recent(self, *, limit: int = 20) -> list[dict[str, Any]]:
        cursor = self._col.find({}).sort([("generated_at", -1)]).limit(limit)
        return [doc async for doc in cursor]

    async def get(self, run_id: str) -> dict[str, Any] | None:
        return await self._col.find_one({"run_id": run_id})


def _floor_hour(value: Any) -> datetime | None:
    if not isinstance(value, datetime):
        return None
    moment = _ensure_utc(value)
    return moment.replace(minute=0, second=0, microsecond=0)


def _iso(value: datetime) -> str:
    return _ensure_utc(value).isoformat().replace("+00:00", "Z")


class StatsRepository:
    """Dashboard aggregations.

    Every query starts from an indexed equality/range match and is bounded by
    ``max_scan`` so a roaming ``find()`` can never grow without limit.
    """

    def __init__(self, db: AsyncDatabase[dict[str, object]], *, max_scan: int = 50000) -> None:
        self._events = db.events
        self._alerts = db.alerts
        self._incidents = db.incidents
        self._max_scan = max_scan

    async def overview(self, *, since: datetime, hours: int) -> dict[str, Any]:
        events_per_hour: Counter[str] = Counter()
        event_total = 0
        cursor = self._events.find({"timestamp": {"$gte": since}}).limit(self._max_scan)
        async for doc in cursor:
            hour = _floor_hour(doc.get("timestamp"))
            if hour is None:
                continue
            events_per_hour[_iso(hour)] += 1
            event_total += 1

        alerts_per_hour: Counter[str] = Counter()
        severity: Counter[str] = Counter({"low": 0, "medium": 0, "high": 0, "critical": 0})
        ip_counts: Counter[str] = Counter()
        tactic_counts: Counter[str] = Counter()
        alerts_in_window = 0
        cursor = self._alerts.find({"created_at": {"$gte": since}}).limit(self._max_scan)
        async for doc in cursor:
            alerts_in_window += 1
            hour = _floor_hour(doc.get("created_at"))
            if hour is not None:
                alerts_per_hour[_iso(hour)] += 1
            severity_value = doc.get("severity")
            if isinstance(severity_value, str):
                severity[severity_value] += 1
            entities = doc.get("entities")
            if isinstance(entities, dict):
                source_ip = entities.get("source_ip")
                if isinstance(source_ip, str) and source_ip:
                    ip_counts[source_ip] += 1
            attack = doc.get("attack")
            if isinstance(attack, list):
                for tag in attack:
                    if isinstance(tag, dict):
                        tactic = tag.get("tactic")
                        if isinstance(tactic, str) and tactic:
                            tactic_counts[tactic] += 1

        open_alerts = 0
        cursor = self._alerts.find(
            {"status": {"$in": ["new", "investigating"]}}
        ).limit(self._max_scan)
        async for _doc in cursor:
            open_alerts += 1

        open_incidents = 0
        cursor = self._incidents.find(
            {"status": "open", "merged_into": None}
        ).limit(self._max_scan)
        async for _doc in cursor:
            open_incidents += 1

        return {
            "generated_at": _iso(datetime.now(UTC)),
            "window_hours": hours,
            "events": {
                "in_window": event_total,
                "per_hour": self._hour_series(events_per_hour),
            },
            "alerts": {
                "open": open_alerts,
                "in_window": alerts_in_window,
                "severity": dict(severity),
                "per_hour": self._hour_series(alerts_per_hour),
            },
            "incidents": {"open": open_incidents},
            "top_source_ips": [
                {"source_ip": ip, "count": count} for ip, count in ip_counts.most_common(5)
            ],
            "top_tactics": [
                {"tactic": tactic, "count": count}
                for tactic, count in tactic_counts.most_common(5)
            ],
        }

    @staticmethod
    def _hour_series(buckets: Counter[str]) -> list[dict[str, Any]]:
        return [{"hour": hour, "count": buckets[hour]} for hour in sorted(buckets)]


async def write_audit_log(
    db: AsyncDatabase[dict[str, object]],
    *,
    actor: str,
    action: str,
    target: str,
    result: str,
    ip: str | None,
) -> None:
    doc: dict[str, Any] = {
        "ts": datetime.now(UTC),
        "actor": actor,
        "action": action,
        "target": target,
        "result": result,
        "ip": ip,
    }
    await db.audit_log.insert_one(doc)
