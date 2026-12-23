from __future__ import annotations

import hashlib
import uuid
from collections import deque
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Any

from sentinelx.detection.dsl import matches
from sentinelx.detection.models import Rule

ALERT_NAMESPACE = uuid.UUID("b1c2d3e4-5f60-4718-9a2b-3c4d5e6f7a8b")


def _ensure_utc(value: datetime) -> datetime:
    if value.tzinfo is None:
        return value.replace(tzinfo=UTC)
    return value.astimezone(UTC)


def _iso(value: Any) -> Any:
    if isinstance(value, datetime):
        return _ensure_utc(value).isoformat().replace("+00:00", "Z")
    return value


def _dedup_key(rule_id: str, group_key: str, episode_start_bucket: int) -> str:
    payload = f"{rule_id}|{group_key}|{episode_start_bucket}".encode()
    return hashlib.sha256(payload).hexdigest()


def _alert_id(dedup_key: str) -> str:
    return str(uuid.uuid5(ALERT_NAMESPACE, dedup_key))


def _group_key(fields: Sequence[str], event: dict[str, Any]) -> str:
    parts: list[str] = []
    for name in fields:
        value = _get(event, name)
        parts.append("" if value is None else str(value))
    return "|".join(parts)


def _get(event: dict[str, Any], path: str) -> Any:
    current: Any = event
    for part in path.split("."):
        if not isinstance(current, dict):
            return None
        current = current.get(part)
        if current is None:
            return None
    return current


def _snapshot(event: dict[str, Any]) -> dict[str, Any]:
    process = event.get("process")
    if not isinstance(process, dict):
        process = {}
    raw = event.get("raw")
    return {
        "event_id": event.get("event_id"),
        "timestamp": _iso(event.get("timestamp")),
        "source": event.get("source"),
        "hostname": event.get("hostname"),
        "event_type": event.get("event_type"),
        "user": event.get("user"),
        "target_user": event.get("target_user"),
        "source_ip": event.get("source_ip"),
        "logon_type": event.get("logon_type"),
        "process": {
            "image": process.get("image"),
            "cmdline": process.get("cmdline"),
            "parent_image": process.get("parent_image"),
        },
        "fields": event.get("fields") or {},
        "raw": (str(raw)[:2048] if raw else None),
    }


def _entities(event: dict[str, Any]) -> dict[str, Any]:
    return {
        "user": event.get("user"),
        "source_ip": event.get("source_ip"),
        "hostname": event.get("hostname"),
    }


@dataclass
class _WindowEvent:
    timestamp: datetime
    event_id: str
    snapshot: dict[str, Any]


@dataclass
class _Episode:
    rule: Rule
    group_key: str
    dedup_key: str
    alert_id: str
    entities: dict[str, Any]
    dataset_id: str | None
    first_event_at: datetime
    last_event_at: datetime
    event_count: int
    evidence_ids: list[str] = field(default_factory=list)
    snapshots: list[dict[str, Any]] = field(default_factory=list)


@dataclass
class _RuleState:
    windows: dict[str, deque[_WindowEvent]] = field(default_factory=dict)
    episodes: dict[str, _Episode] = field(default_factory=dict)
    step_one: dict[str, deque[_WindowEvent]] = field(default_factory=dict)


class DetectionEngine:
    """Sequential, event-time detection engine.

    The engine is deliberately pure/in-memory: it returns alert documents for a
    repository to upsert, so it can be unit tested and replayed for warm start.
    """

    def __init__(
        self,
        rules: Sequence[Rule],
        *,
        grace_seconds: int = 60,
        key_cap: int = 50000,
        evidence_event_cap: int = 100,
        evidence_snapshot_cap: int = 20,
        now: Callable[[], datetime] | None = None,
    ) -> None:
        self.rules: list[Rule] = [rule for rule in rules if rule.enabled]
        self._states: dict[str, _RuleState] = {rule.id: _RuleState() for rule in self.rules}
        self.grace = timedelta(seconds=grace_seconds)
        self.key_cap = key_cap
        self.evidence_event_cap = evidence_event_cap
        self.evidence_snapshot_cap = evidence_snapshot_cap
        self._now = now or (lambda: datetime.now(UTC))
        self._keys: set[tuple[str, str]] = set()
        self._seen: dict[str, datetime] = {}
        self._max_seen: datetime | None = None
        self.late_events = 0
        self.key_cap_hits = 0

    @property
    def longest_window_seconds(self) -> int:
        return max((rule.longest_seconds() for rule in self.rules), default=0)

    @property
    def watermark(self) -> datetime | None:
        if self._max_seen is None:
            return None
        return self._max_seen - self.grace

    def process(self, event: dict[str, Any]) -> list[dict[str, Any]]:
        raw_ts = event.get("timestamp")
        event_id = event.get("event_id")
        if not isinstance(raw_ts, datetime) or not event_id:
            return []
        ts = _ensure_utc(raw_ts)
        event_id = str(event_id)

        watermark = self.watermark
        if watermark is not None and ts < watermark:
            self.late_events += 1
            return []
        if event_id in self._seen:
            return []

        self._seen[event_id] = ts
        if self._max_seen is None or ts > self._max_seen:
            self._max_seen = ts
            self._evict_seen()

        actions: list[dict[str, Any]] = []
        for rule in self.rules:
            actions.extend(self._process_rule(rule, event, ts))
        return actions

    def _process_rule(
        self, rule: Rule, event: dict[str, Any], ts: datetime
    ) -> list[dict[str, Any]]:
        state = self._states[rule.id]
        if rule.type == "stateless":
            if rule.match and matches(rule.match, event):
                return [self._stateless_alert(rule, event, ts)]
            return []
        if rule.type == "threshold":
            return self._process_threshold(rule, state, event, ts)
        if rule.type == "distinct_count":
            return self._process_distinct(rule, state, event, ts)
        if rule.type == "sequence":
            return self._process_sequence(rule, state, event, ts)
        return []

    def _stateless_alert(
        self, rule: Rule, event: dict[str, Any], ts: datetime
    ) -> dict[str, Any]:
        event_id = str(event["event_id"])
        dedup = _dedup_key(rule.id, event_id, 0)
        episode = _Episode(
            rule=rule,
            group_key=event_id,
            dedup_key=dedup,
            alert_id=_alert_id(dedup),
            entities=_entities(event),
            dataset_id=event.get("dataset_id"),
            first_event_at=ts,
            last_event_at=ts,
            event_count=1,
            evidence_ids=[event_id],
            snapshots=[_snapshot(event)],
        )
        return self._alert_doc(episode)

    def _process_threshold(
        self, rule: Rule, state: _RuleState, event: dict[str, Any], ts: datetime
    ) -> list[dict[str, Any]]:
        assert rule.group_by is not None
        key = _group_key(rule.group_by, event)
        if not self._ensure_key(rule.id, key):
            return []
        window = state.windows.setdefault(key, deque())
        self._append(window, _WindowEvent(ts, str(event["event_id"]), _snapshot(event)))
        self._prune(window, ts, rule.window_seconds() or 0)
        if len(window) < (rule.threshold or 1):
            return []
        return [self._episode_action(rule, state, key, event, ts, list(window))]

    def _process_distinct(
        self, rule: Rule, state: _RuleState, event: dict[str, Any], ts: datetime
    ) -> list[dict[str, Any]]:
        assert rule.group_by is not None and rule.distinct_field is not None
        key = _group_key(rule.group_by, event)
        if not self._ensure_key(rule.id, key):
            return []
        window = state.windows.setdefault(key, deque())
        self._append(window, _WindowEvent(ts, str(event["event_id"]), _snapshot(event)))
        self._prune(window, ts, rule.window_seconds() or 0)
        distinct = {
            str(value)
            for entry in window
            if (value := _get(entry.snapshot, rule.distinct_field)) not in (None, "")
        }
        if len(distinct) < (rule.distinct_threshold or 1):
            return []
        return [self._episode_action(rule, state, key, event, ts, list(window))]

    def _process_sequence(
        self, rule: Rule, state: _RuleState, event: dict[str, Any], ts: datetime
    ) -> list[dict[str, Any]]:
        assert rule.steps is not None and rule.by is not None
        step_one, step_two = rule.steps
        key = _group_key(rule.by, event)
        if not self._ensure_key(rule.id, key):
            return []
        window = state.step_one.setdefault(key, deque())
        if matches(step_one.match, event):
            self._append(window, _WindowEvent(ts, str(event["event_id"]), _snapshot(event)))
        self._prune(window, ts, rule.within_seconds() or 0)
        if not matches(step_two.match, event) or len(window) < step_one.count:
            return []
        needed = list(window)[-step_one.count :]
        first = needed[0].timestamp
        bucket = int(first.timestamp() // max(1, rule.within_seconds() or 1))
        dedup = _dedup_key(rule.id, key, bucket)
        evidence = [entry.event_id for entry in needed] + [str(event["event_id"])]
        snapshots = [entry.snapshot for entry in needed] + [_snapshot(event)]
        episode = _Episode(
            rule=rule,
            group_key=key,
            dedup_key=dedup,
            alert_id=_alert_id(dedup),
            entities=_entities(event),
            dataset_id=event.get("dataset_id"),
            first_event_at=first,
            last_event_at=ts,
            event_count=step_one.count + 1,
            evidence_ids=evidence,
            snapshots=snapshots,
        )
        return [self._alert_doc(episode)]

    def _episode_action(
        self,
        rule: Rule,
        state: _RuleState,
        key: str,
        event: dict[str, Any],
        ts: datetime,
        window: list[_WindowEvent],
    ) -> dict[str, Any]:
        episode = state.episodes.get(key)
        if episode is not None and ts <= episode.last_event_at + timedelta(
            seconds=rule.suppress_seconds()
        ):
            self._extend(episode, event, ts)
            return self._alert_doc(episode)

        suppress = rule.suppress_seconds() or rule.window_seconds() or 1
        bucket = int(ts.timestamp() // max(1, suppress))
        dedup = _dedup_key(rule.id, key, bucket)
        episode = _Episode(
            rule=rule,
            group_key=key,
            dedup_key=dedup,
            alert_id=_alert_id(dedup),
            entities=_entities(event),
            dataset_id=event.get("dataset_id"),
            first_event_at=window[0].timestamp,
            last_event_at=ts,
            event_count=len(window),
            evidence_ids=[entry.event_id for entry in window][: self.evidence_event_cap],
            snapshots=[entry.snapshot for entry in window][: self.evidence_snapshot_cap],
        )
        state.episodes[key] = episode
        return self._alert_doc(episode)

    def _extend(self, episode: _Episode, event: dict[str, Any], ts: datetime) -> None:
        episode.last_event_at = ts
        episode.event_count += 1
        if len(episode.evidence_ids) < self.evidence_event_cap:
            episode.evidence_ids.append(str(event["event_id"]))
        if len(episode.snapshots) < self.evidence_snapshot_cap:
            episode.snapshots.append(_snapshot(event))

    def _alert_doc(self, episode: _Episode) -> dict[str, Any]:
        rule = episode.rule
        return {
            "alert_id": episode.alert_id,
            "rule_id": rule.id,
            "rule_version": rule.version,
            "title": rule.title,
            "severity": rule.severity,
            "confidence": rule.confidence,
            "status": "new",
            "verdict": None,
            "created_at": self._now(),
            "first_event_at": episode.first_event_at,
            "last_event_at": episode.last_event_at,
            "event_count": episode.event_count,
            "evidence_event_ids": list(episode.evidence_ids),
            "evidence_snapshot": list(episode.snapshots),
            "entities": episode.entities,
            "attack": [
                {
                    "technique_id": ref.technique,
                    "tactic": ref.tactic,
                    "rationale": ref.rationale,
                }
                for ref in rule.attack
            ],
            "incident_id": None,
            "dedup_key": episode.dedup_key,
            "notes": [],
            "dataset_id": episode.dataset_id,
        }

    def _ensure_key(self, rule_id: str, key: str) -> bool:
        pair = (rule_id, key)
        if pair in self._keys:
            return True
        if len(self._keys) >= self.key_cap:
            self.key_cap_hits += 1
            return False
        self._keys.add(pair)
        return True

    @staticmethod
    def _append(window: deque[_WindowEvent], entry: _WindowEvent) -> None:
        if window and window[-1].timestamp > entry.timestamp:
            window.append(entry)
            ordered = sorted(window, key=lambda item: item.timestamp)
            window.clear()
            window.extend(ordered)
        else:
            window.append(entry)

    @staticmethod
    def _prune(window: deque[_WindowEvent], ts: datetime, seconds: int) -> None:
        cutoff = ts - timedelta(seconds=seconds)
        while window and window[0].timestamp < cutoff:
            window.popleft()

    def _evict_seen(self) -> None:
        if len(self._seen) <= 1024 or self._max_seen is None:
            return
        cutoff = self._max_seen - self.grace - timedelta(seconds=self.longest_window_seconds)
        self._seen = {key: value for key, value in self._seen.items() if value >= cutoff}
