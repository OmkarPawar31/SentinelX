from __future__ import annotations

from datetime import UTC, datetime, timedelta
from typing import Any

from sentinelx.detection.engine import DetectionEngine
from sentinelx.detection.models import Rule

T0 = datetime(2026, 1, 1, 12, 0, tzinfo=UTC)


def _t(seconds: int) -> datetime:
    return T0 + timedelta(seconds=seconds)


def _rule(**data: Any) -> Rule:
    return Rule.model_validate(
        {"id": "SX-001", "version": 1, "title": "Test rule", "severity": "medium", **data}
    )


def _event(index: int, when: datetime, **overrides: Any) -> dict[str, Any]:
    event = {
        "event_id": f"evt-{index}",
        "timestamp": when,
        "event_type": "authentication_failure",
        "user": "alice",
        "source_ip": "10.0.0.1",
        "hostname": "web-01",
        "dataset_id": "ds-1",
    }
    event.update(overrides)
    return event


def _threshold_rule(**data: Any) -> Rule:
    base = {
        "type": "threshold",
        "match": {"event_type": "authentication_failure"},
        "group_by": ["source_ip", "user"],
        "window": "5m",
        "threshold": 8,
        "suppress": "5m",
    }
    base.update(data)
    return _rule(**base)


def test_threshold_fires_at_eight_and_suppresses_followups() -> None:
    engine = DetectionEngine([_threshold_rule()])
    fired: list[dict[str, Any]] = []
    for index in range(7):
        fired.extend(engine.process(_event(index, _t(index))))
    assert fired == []

    alerts = engine.process(_event(7, _t(7)))
    assert len(alerts) == 1
    alert = alerts[0]
    assert alert["rule_id"] == "SX-001"
    assert alert["status"] == "new"
    assert alert["event_count"] == 8
    assert len(alert["evidence_event_ids"]) == 8
    assert len(alert["evidence_snapshot"]) == 8
    assert alert["alert_id"]

    follow_up = engine.process(_event(8, _t(8)))
    assert len(follow_up) == 1
    assert follow_up[0]["alert_id"] == alert["alert_id"]
    assert follow_up[0]["event_count"] == 9


def test_duplicate_event_id_is_ignored() -> None:
    engine = DetectionEngine([_threshold_rule()])
    for index in range(8):
        engine.process(_event(index, _t(index)))
    assert engine.process(_event(7, _t(9))) == []


def test_suppression_window_starts_a_new_episode() -> None:
    engine = DetectionEngine([_threshold_rule()])
    first: list[dict[str, Any]] = []
    for index in range(8):
        first.extend(engine.process(_event(index, _t(index))))
    assert len(first) == 1
    second: list[dict[str, Any]] = []
    for index in range(8, 16):
        second.extend(engine.process(_event(index, _t(400 + index))))
    assert len(second) == 1
    assert first[0]["alert_id"] != second[0]["alert_id"]


def test_stateless_rule_matches_any_composition() -> None:
    rule = _rule(
        id="SX-004",
        type="stateless",
        match={"any": [{"event_type": "sensitive_file_access"}, {"user": "root"}]},
    )
    engine = DetectionEngine([rule])
    alerts = engine.process(_event(0, T0, event_type="sensitive_file_access"))
    assert len(alerts) == 1
    assert alerts[0]["rule_id"] == "SX-004"
    assert alerts[0]["event_count"] == 1
    assert engine.process(_event(1, _t(1))) == []


def test_distinct_count_uses_unique_values() -> None:
    rule = _rule(
        id="SX-002",
        type="distinct_count",
        match={"event_type": "authentication_failure"},
        group_by=["source_ip"],
        window="10m",
        distinct_field="user",
        distinct_threshold=3,
        suppress="5m",
    )
    engine = DetectionEngine([rule])
    assert engine.process(_event(0, _t(0), user="alice")) == []
    assert engine.process(_event(1, _t(1), user="bob")) == []
    assert engine.process(_event(2, _t(2), user="alice")) == []
    alerts = engine.process(_event(3, _t(3), user="carol"))
    assert len(alerts) == 1
    assert alerts[0]["rule_id"] == "SX-002"


def test_sequence_requires_failures_then_success() -> None:
    rule = _rule(
        id="SX-003",
        type="sequence",
        steps=[
            {
                "name": "failures",
                "match": {"event_type": "authentication_failure"},
                "count": 5,
            },
            {"name": "success", "match": {"event_type": "authentication_success"}},
        ],
        by=["user", "source_ip"],
        within="10m",
    )
    engine = DetectionEngine([rule])
    for index in range(4):
        assert engine.process(_event(index, _t(index))) == []
    success = _event(4, _t(4), event_type="authentication_success")
    assert engine.process(success) == []

    for index in range(5):
        engine.process(_event(10 + index, _t(10 + index)))
    alerts = engine.process(_event(20, _t(20), event_type="authentication_success"))
    assert len(alerts) == 1
    assert alerts[0]["event_count"] == 6


def test_late_events_are_counted_but_not_evaluated() -> None:
    rule = _rule(type="stateless", match={"event_type": "authentication_failure"})
    engine = DetectionEngine([rule], grace_seconds=60)
    assert engine.process(_event(0, _t(7200)))
    late = engine.process(_event(1, _t(0)))
    assert late == []
    assert engine.late_events == 1


def test_key_cap_bounds_memory() -> None:
    rule = _threshold_rule(threshold=1, window="1m", group_by=["source_ip"])
    engine = DetectionEngine([rule], key_cap=1)
    assert engine.process(_event(0, _t(0), source_ip="10.0.0.1"))
    blocked = engine.process(_event(1, _t(1), source_ip="10.0.0.2"))
    assert blocked == []
    assert engine.key_cap_hits == 1
