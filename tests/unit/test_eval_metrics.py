from __future__ import annotations

from datetime import UTC, datetime, timedelta
from typing import Any

from eval.metrics import compute_e1, compute_e2, match_episodes

BASE = datetime(2026, 1, 15, 10, 0, 0, tzinfo=UTC)


def _label(
    scenario_id: str,
    scenario_type: str,
    offset_minutes: int,
    duration_minutes: int,
    rules: list[str],
    entities: dict[str, Any] | None = None,
) -> dict[str, Any]:
    start = BASE + timedelta(minutes=offset_minutes)
    end = start + timedelta(minutes=duration_minutes)
    return {
        "scenario_id": scenario_id,
        "scenario_type": scenario_type,
        "start": start.isoformat(),
        "end": end.isoformat(),
        "entities": entities or {},
        "expected_rule_ids": rules,
    }


def _alert(
    alert_id: str,
    rule_id: str,
    offset_minutes: int,
    duration_minutes: int,
    incident_id: str | None = None,
    entities: dict[str, Any] | None = None,
) -> dict[str, Any]:
    first = BASE + timedelta(minutes=offset_minutes)
    last = first + timedelta(minutes=duration_minutes)
    return {
        "alert_id": alert_id,
        "rule_id": rule_id,
        "first_event_at": first,
        "last_event_at": last,
        "incident_id": incident_id,
        "entities": entities or {},
    }


def _labels() -> list[dict[str, Any]]:
    return [
        _label("s1", "brute_force", 0, 5, ["SX-001"]),
        _label("s2", "password_spraying", 60, 10, ["SX-002"]),
        _label("s3", "multi_stage_chain", 120, 5, ["SX-001", "SX-006"]),
    ]


def test_perfect_match_scores_one() -> None:
    alerts = [
        _alert("a1", "SX-001", 0, 4, "i1"),
        _alert("a2", "SX-002", 60, 8, "i2"),
        _alert("c1", "SX-001", 120, 2, "i3"),
        _alert("c2", "SX-006", 122, 1, "i3"),
    ]
    metrics = compute_e1(_labels(), alerts)
    assert metrics["expected_episodes"] == 4
    assert metrics["true_positives"] == 4
    assert metrics["false_positives"] == 0
    assert metrics["false_negatives"] == 0
    assert metrics["precision"] == 1.0
    assert metrics["recall"] == 1.0
    assert metrics["f1"] == 1.0
    assert metrics["scenario_coverage"] == 1.0
    assert metrics["benign_window_unexpected_alerts"] == 0


def test_duplicate_same_rule_alert_counts_as_false_positive() -> None:
    alerts = [
        _alert("a1", "SX-001", 0, 4, "i1"),
        _alert("dup", "SX-001", 1, 1, "i1"),
        _alert("a2", "SX-002", 60, 8, "i2"),
        _alert("c1", "SX-001", 120, 2, "i3"),
        _alert("c2", "SX-006", 122, 1, "i3"),
    ]
    metrics = compute_e1(_labels(), alerts)
    assert metrics["true_positives"] == 4
    assert metrics["unmatched_alerts"] == 1
    assert metrics["false_positives"] == 1
    assert metrics["related_unexpected_alerts"] == 0
    assert metrics["benign_window_unexpected_alerts"] == 0
    assert metrics["precision"] == 0.8


def test_missing_detection_counts_as_false_negative() -> None:
    alerts = [
        _alert("a1", "SX-001", 0, 4, "i1"),
        _alert("c1", "SX-001", 120, 2, "i3"),
        _alert("c2", "SX-006", 122, 1, "i3"),
    ]
    metrics = compute_e1(_labels(), alerts)
    assert metrics["false_negatives"] == 1
    assert metrics["recall"] == round(3 / 4, 4)
    assert metrics["scenarios"][1]["matched"] is False


def test_alert_outside_windows_is_benign_false_positive() -> None:
    alerts = [
        _alert("a1", "SX-001", 0, 4, "i1"),
        _alert("a2", "SX-002", 60, 8, "i2"),
        _alert("c1", "SX-001", 120, 2, "i3"),
        _alert("c2", "SX-006", 122, 1, "i3"),
        _alert("far", "SX-001", 300, 1, "i9"),
    ]
    metrics = compute_e1(_labels(), alerts)
    assert metrics["benign_window_unexpected_alerts"] == 1
    assert metrics["related_unexpected_alerts"] == 0


def test_matching_is_one_to_one() -> None:
    labels = [_label("s1", "brute_force", 0, 5, ["SX-001"])]
    alerts = [_alert("a", "SX-001", 0, 2), _alert("b", "SX-001", 1, 2)]
    result = match_episodes(labels, alerts)
    assert len(result.matches) == 1
    assert len(result.unmatched_alerts) == 1


def test_zero_length_stateless_alert_matches_window() -> None:
    labels = [_label("s1", "encoded_powershell", 0, 1, ["SX-006"])]
    point = BASE + timedelta(seconds=30)
    alerts = [
        {
            "alert_id": "a",
            "rule_id": "SX-006",
            "first_event_at": point,
            "last_event_at": point,
        }
    ]
    metrics = compute_e1(labels, alerts)
    assert metrics["true_positives"] == 1
    assert metrics["scenarios"][0]["matched"] is True


def test_per_rule_metrics() -> None:
    labels = [
        _label("s1", "brute_force", 0, 5, ["SX-001"]),
        _label("s2", "log_cleared", 10, 11, ["SX-010"]),
    ]
    alerts = [
        _alert("a", "SX-001", 0, 5),
        _alert("b", "SX-001", 0, 5),
        _alert("c", "SX-002", 0, 5),
    ]
    metrics = compute_e1(labels, alerts)
    per_rule = metrics["per_rule"]
    assert per_rule["SX-001"]["true_positives"] == 1
    assert per_rule["SX-001"]["false_positives"] == 1
    assert per_rule["SX-001"]["precision"] == 0.5
    assert per_rule["SX-010"]["false_negatives"] == 1
    assert per_rule["SX-010"]["recall"] == 0.0
    assert per_rule["SX-002"]["precision"] is None


def test_e2_groups_chain_into_single_incident() -> None:
    labels = _labels()
    alerts = [
        _alert("a1", "SX-001", 0, 4, "i1"),
        _alert("a2", "SX-002", 60, 8, "i2"),
        _alert("c1", "SX-001", 120, 2, "i3"),
        _alert("c2", "SX-006", 122, 1, "i3"),
    ]
    incidents = [
        {"incident_id": "i1", "alert_ids": ["a1"]},
        {"incident_id": "i2", "alert_ids": ["a2"]},
        {"incident_id": "i3", "alert_ids": ["c1", "c2"]},
    ]
    metrics = compute_e2(labels, alerts, incidents)
    assert metrics["alerts_total"] == 4
    assert metrics["incidents_total"] == 3
    assert metrics["multi_alert_incidents"] == 1
    assert metrics["grouping_purity"] == 1.0
    assert metrics["scenarios_single_incident"] == 3
    assert metrics["chain_linked_to_single_incident"] is True
    assert metrics["alert_to_incident_reduction"] == round(4 / 3, 4)


def test_matching_requires_entity_overlap() -> None:
    labels = [
        _label(
            "s1",
            "brute_force",
            0,
            5,
            ["SX-001"],
            {"source_ip": "203.0.113.10", "user": "alice"},
        )
    ]
    alerts = [
        _alert(
            "a1",
            "SX-001",
            0,
            4,
            entities={"source_ip": "203.0.113.99", "user": "bob"},
        )
    ]
    metrics = compute_e1(labels, alerts)
    assert metrics["true_positives"] == 0
    assert metrics["false_positives"] == 1
    assert metrics["related_unexpected_alerts"] == 0


def test_matching_ties_break_by_scenario_id() -> None:
    labels = [
        _label("b", "brute_force", 0, 5, ["SX-001"], {"user": "alice"}),
        _label("a", "brute_force", 0, 5, ["SX-001"], {"user": "alice"}),
    ]
    alerts = [_alert("a1", "SX-001", 0, 4, entities={"user": "alice"})]
    result = match_episodes(labels, alerts)
    assert len(result.matches) == 1
    assert result.matches[0].scenario_id == "a"


def test_zero_denominators_report_none() -> None:
    metrics = compute_e1([], [])
    assert metrics["precision"] is None
    assert metrics["recall"] is None
    assert metrics["f1"] is None
    assert metrics["scenario_coverage"] is None
    assert metrics["benign_window_fpr"]["false_positive_rate"] is None


def test_benign_window_fpr_and_rate_per_hour() -> None:
    labels = _labels()
    alerts = [
        _alert("a1", "SX-001", 0, 4, "i1"),
        _alert("a2", "SX-002", 60, 8, "i2"),
        _alert("c1", "SX-001", 120, 2, "i3"),
        _alert("c2", "SX-006", 122, 1, "i3"),
        _alert("far", "SX-001", 30, 1, "i9"),
    ]
    metrics = compute_e1(
        labels,
        alerts,
        dataset_start=BASE,
        dataset_end=BASE + timedelta(minutes=180),
    )
    benign = metrics["benign_window_fpr"]
    assert benign["benign_windows"] == 15
    assert benign["benign_windows_with_fp"] == 1
    assert benign["benign_fp_alerts"] == 1
    assert benign["false_positive_rate"] == round(1 / 15, 4)
    assert benign["false_positives_per_benign_hour"] == 0.4


def test_e2_overmerge_rate() -> None:
    labels = [
        _label("s1", "brute_force", 0, 5, ["SX-001"]),
        _label("s2", "password_spraying", 60, 5, ["SX-002"]),
    ]
    alerts = [
        _alert("a1", "SX-001", 0, 4, "i1"),
        _alert("a2", "SX-002", 60, 4, "i1"),
    ]
    incidents = [{"incident_id": "i1", "alert_ids": ["a1", "a2"]}]
    metrics = compute_e2(labels, alerts, incidents)
    assert metrics["overmerged_incidents"] == 1
    assert metrics["overmerge_rate"] == 1.0
    assert metrics["incidents"][0]["overmerged"] is True
