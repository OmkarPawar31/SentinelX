from __future__ import annotations

from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any

DEFAULT_TOLERANCE_SECONDS = 120
BENIGN_WINDOW_MINUTES = 10


def _as_datetime(value: Any) -> datetime | None:
    if isinstance(value, datetime):
        return value if value.tzinfo else value.replace(tzinfo=UTC)
    if isinstance(value, str):
        text = value.strip().replace("Z", "+00:00")
        try:
            parsed = datetime.fromisoformat(text)
        except ValueError:
            return None
        return parsed if parsed.tzinfo else parsed.replace(tzinfo=UTC)
    return None


def _label_window(label: dict[str, Any]) -> tuple[datetime, datetime] | None:
    start = _as_datetime(label.get("start"))
    end = _as_datetime(label.get("end"))
    if start is None or end is None:
        return None
    if end < start:
        start, end = end, start
    return start, end


def _alert_window(alert: dict[str, Any]) -> tuple[datetime, datetime] | None:
    first = _as_datetime(alert.get("first_event_at")) or _as_datetime(alert.get("created_at"))
    last = _as_datetime(alert.get("last_event_at")) or first
    if first is None or last is None:
        return None
    if last < first:
        first, last = last, first
    return first, last


def _entity_values(value: Any) -> set[str]:
    if value is None or isinstance(value, bool):
        return set()
    if isinstance(value, str):
        text = value.strip().casefold()
        return {text} if text else set()
    if isinstance(value, dict):
        result: set[str] = set()
        for item in value.values():
            result.update(_entity_values(item))
        return result
    if isinstance(value, (list, tuple, set)):
        result = set()
        for item in value:
            result.update(_entity_values(item))
        return result
    return {str(value).strip().casefold()}


def _entities_overlap(label: dict[str, Any], alert: dict[str, Any]) -> bool:
    expected = _entity_values(label.get("entities"))
    actual = _entity_values(alert.get("entities"))
    if not expected or not actual:
        return True
    return bool(expected & actual)


def _overlap_seconds(
    a: tuple[datetime, datetime], b: tuple[datetime, datetime]
) -> float:
    start = max(a[0], b[0])
    end = min(a[1], b[1])
    return max(0.0, (end - start).total_seconds())


def _intersects(a: tuple[datetime, datetime], b: tuple[datetime, datetime]) -> bool:
    return a[0] <= b[1] and b[0] <= a[1]


def _strictly_overlaps(a: tuple[datetime, datetime], b: tuple[datetime, datetime]) -> bool:
    return a[0] < b[1] and b[0] < a[1]


def _padded(window: tuple[datetime, datetime], tolerance: timedelta) -> tuple[datetime, datetime]:
    return window[0] - tolerance, window[1] + tolerance


def _iou(a: tuple[datetime, datetime], b: tuple[datetime, datetime]) -> float:
    inter = _overlap_seconds(a, b)
    if inter <= 0:
        return 0.0
    union = (max(a[1], b[1]) - min(a[0], b[0])).total_seconds()
    return inter / union if union > 0 else 0.0


def _ratio(numerator: int, denominator: int) -> float | None:
    return round(numerator / denominator, 4) if denominator else None


@dataclass(frozen=True)
class EpisodeMatch:
    label_index: int
    alert_index: int
    scenario_id: str
    scenario_type: str
    rule_id: str
    iou: float
    overlap_seconds: float


@dataclass(frozen=True)
class MatchResult:
    matches: list[EpisodeMatch]
    unmatched_alerts: list[int]
    matched_rules: dict[int, set[str]]
    expected_episodes: int


def _expected_rules(label: dict[str, Any]) -> list[str]:
    return [str(item) for item in label.get("expected_rule_ids") or []]


def match_episodes(
    labels: list[dict[str, Any]],
    alerts: list[dict[str, Any]],
    *,
    iou_threshold: float = 0.0,
    tolerance_seconds: int = DEFAULT_TOLERANCE_SECONDS,
) -> MatchResult:
    tolerance = timedelta(seconds=tolerance_seconds)
    slots: list[tuple[int, str, tuple[datetime, datetime]]] = []
    for label_index, label in enumerate(labels):
        window = _label_window(label)
        if window is None:
            continue
        for rule_id in _expected_rules(label):
            slots.append((label_index, rule_id, window))

    used_slots: set[int] = set()
    used_alerts: set[int] = set()
    matches: list[EpisodeMatch] = []
    matched_rules: dict[int, set[str]] = {}
    def _alert_start(index: int) -> datetime:
        window = _alert_window(alerts[index])
        return window[0] if window else datetime.max.replace(tzinfo=UTC)

    ordered_alerts = sorted(
        range(len(alerts)),
        key=lambda index: (_alert_start(index), str(alerts[index].get("alert_id"))),
    )
    for alert_index in ordered_alerts:
        alert = alerts[alert_index]
        alert_window = _alert_window(alert)
        if alert_window is None:
            continue
        rule_id = str(alert.get("rule_id"))
        candidates: list[tuple[float, int, str, float]] = []
        for slot_index, (_label_index, slot_rule, window) in enumerate(slots):
            if slot_index in used_slots or slot_rule != rule_id:
                continue
            label = labels[_label_index]
            if not _entities_overlap(label, alert):
                continue
            padded = _padded(window, tolerance)
            if not _intersects(padded, alert_window):
                continue
            score = _overlap_seconds(padded, _padded(alert_window, tolerance))
            if score <= 0:
                continue
            similarity = _iou(window, alert_window)
            if similarity < iou_threshold:
                continue
            scenario_id = str(label.get("scenario_id"))
            candidates.append((score, slot_index, scenario_id, similarity))
        if not candidates:
            continue
        candidates.sort(key=lambda item: (-item[0], item[2], item[1]))
        score, slot_index, _scenario_id, similarity = candidates[0]
        used_slots.add(slot_index)
        used_alerts.add(alert_index)
        label_index, matched_rule, _window = slots[slot_index]
        label = labels[label_index]
        matched_rules.setdefault(label_index, set()).add(matched_rule)
        matches.append(
            EpisodeMatch(
                label_index=label_index,
                alert_index=alert_index,
                scenario_id=str(label.get("scenario_id")),
                scenario_type=str(label.get("scenario_type")),
                rule_id=matched_rule,
                iou=round(similarity, 4),
                overlap_seconds=round(score, 3),
            )
        )

    return MatchResult(
        matches=matches,
        unmatched_alerts=sorted(set(range(len(alerts))) - used_alerts),
        matched_rules=matched_rules,
        expected_episodes=len(slots),
    )


def assign_alerts(
    labels: list[dict[str, Any]],
    alerts: list[dict[str, Any]],
    *,
    tolerance_seconds: int = DEFAULT_TOLERANCE_SECONDS,
) -> dict[int, int]:
    tolerance = timedelta(seconds=tolerance_seconds)
    mapping: dict[int, int] = {}
    for alert_index, alert in enumerate(alerts):
        alert_window = _alert_window(alert)
        if alert_window is None:
            continue
        rule_id = str(alert.get("rule_id"))
        candidates: list[tuple[float, str, int]] = []
        for label_index, label in enumerate(labels):
            window = _label_window(label)
            if window is None or rule_id not in _expected_rules(label):
                continue
            if not _entities_overlap(label, alert):
                continue
            padded = _padded(window, tolerance)
            if not _intersects(padded, alert_window):
                continue
            score = _overlap_seconds(padded, _padded(alert_window, tolerance))
            candidates.append((score, str(label.get("scenario_id")), label_index))
        if candidates:
            candidates.sort(key=lambda item: (-item[0], item[1], item[2]))
            mapping[alert_index] = candidates[0][2]
    return mapping


def _related_unmatched(
    labels: list[dict[str, Any]],
    alerts: list[dict[str, Any]],
    unmatched_alerts: list[int],
    tolerance_seconds: int,
) -> tuple[set[int], set[int]]:
    tolerance = timedelta(seconds=tolerance_seconds)
    labels_with_windows = [
        label for label in labels if _label_window(label) is not None
    ]
    related: set[int] = set()
    benign: set[int] = set()
    for index in unmatched_alerts:
        alert = alerts[index]
        alert_window = _alert_window(alert)
        if alert_window is None:
            benign.add(index)
            continue
        in_scenario = False
        other_rule = False
        alert_rule = str(alert.get("rule_id"))
        for label in labels_with_windows:
            window = _label_window(label)
            if window is None or not _entities_overlap(label, alert):
                continue
            if not _intersects(_padded(window, tolerance), alert_window):
                continue
            in_scenario = True
            if alert_rule not in _expected_rules(label):
                other_rule = True
                break
        if other_rule:
            related.add(index)
        elif not in_scenario:
            benign.add(index)
    return related, benign


def _benign_window_metrics(
    labels: list[dict[str, Any]],
    alerts: list[dict[str, Any]],
    benign_alerts: set[int],
    *,
    dataset_start: datetime | None,
    dataset_end: datetime | None,
    window_minutes: int,
) -> dict[str, Any]:
    window = timedelta(minutes=window_minutes)
    benign_windows: list[tuple[datetime, datetime]] = []
    if dataset_start is not None and dataset_end is not None and dataset_end > dataset_start:
        attack_windows = [
            parsed
            for parsed in (_label_window(label) for label in labels)
            if parsed is not None
        ]
        cursor = dataset_start
        while cursor + window <= dataset_end:
            end = cursor + window
            if not any(_strictly_overlaps((cursor, end), attack) for attack in attack_windows):
                benign_windows.append((cursor, end))
            cursor = end
    alert_stamps = [
        stamp
        for index in benign_alerts
        if (window_info := _alert_window(alerts[index])) is not None
        for stamp in [window_info[0]]
    ]
    windows_with_alerts = sum(
        1
        for benign in benign_windows
        if any(benign[0] <= stamp < benign[1] for stamp in alert_stamps)
    )
    hours = len(benign_windows) * window_minutes / 60
    return {
        "benign_window_minutes": window_minutes,
        "benign_windows": len(benign_windows),
        "benign_windows_with_fp": windows_with_alerts,
        "benign_fp_alerts": len(alert_stamps),
        "false_positive_rate": _ratio(windows_with_alerts, len(benign_windows)),
        "false_positives_per_benign_hour": (
            round(len(alert_stamps) / hours, 4) if hours else None
        ),
    }


def compute_e1(
    labels: list[dict[str, Any]],
    alerts: list[dict[str, Any]],
    *,
    iou_threshold: float = 0.0,
    tolerance_seconds: int = DEFAULT_TOLERANCE_SECONDS,
    dataset_start: datetime | None = None,
    dataset_end: datetime | None = None,
    benign_window_minutes: int = BENIGN_WINDOW_MINUTES,
) -> dict[str, Any]:
    result = match_episodes(
        labels, alerts, iou_threshold=iou_threshold, tolerance_seconds=tolerance_seconds
    )
    related, benign = _related_unmatched(
        labels, alerts, result.unmatched_alerts, tolerance_seconds
    )
    false_positive_indices = [
        index for index in result.unmatched_alerts if index not in related
    ]
    true_positives = len(result.matches)
    false_positives = len(false_positive_indices)
    false_negatives = max(0, result.expected_episodes - true_positives)
    precision = _ratio(true_positives, true_positives + false_positives)
    recall = _ratio(true_positives, true_positives + false_negatives)
    f1 = (
        round(2 * precision * recall / (precision + recall), 4)
        if precision is not None and recall is not None and (precision + recall)
        else None
    )

    scenarios: list[dict[str, Any]] = []
    type_totals: dict[str, int] = {}
    type_matched: dict[str, int] = {}
    covered = 0
    for index, label in enumerate(labels):
        expected = set(_expected_rules(label))
        matched = result.matched_rules.get(index, set())
        scenario_type = str(label.get("scenario_type"))
        type_totals[scenario_type] = type_totals.get(scenario_type, 0) + 1
        has_match = bool(matched)
        if has_match:
            covered += 1
            type_matched[scenario_type] = type_matched.get(scenario_type, 0) + 1
        scenarios.append(
            {
                "scenario_id": str(label.get("scenario_id")),
                "scenario_type": scenario_type,
                "expected_rule_ids": sorted(expected),
                "matched_rule_ids": sorted(matched),
                "missing_rule_ids": sorted(expected - matched),
                "matched": has_match,
            }
        )

    alerts_by_rule: dict[str, int] = {}
    for alert in alerts:
        rule_id = str(alert.get("rule_id"))
        alerts_by_rule[rule_id] = alerts_by_rule.get(rule_id, 0) + 1

    per_rule_expected: dict[str, int] = {}
    for label in labels:
        for rule_id in _expected_rules(label):
            per_rule_expected[rule_id] = per_rule_expected.get(rule_id, 0) + 1
    per_rule_true_positives: dict[str, int] = {}
    for match in result.matches:
        per_rule_true_positives[match.rule_id] = (
            per_rule_true_positives.get(match.rule_id, 0) + 1
        )
    per_rule_false_positives: dict[str, int] = {}
    for index in false_positive_indices:
        rule_id = str(alerts[index].get("rule_id"))
        per_rule_false_positives[rule_id] = per_rule_false_positives.get(rule_id, 0) + 1

    per_rule: dict[str, dict[str, Any]] = {}
    for rule_id in sorted(set(per_rule_expected) | set(alerts_by_rule)):
        expected_rule = per_rule_expected.get(rule_id, 0)
        tp_rule = per_rule_true_positives.get(rule_id, 0)
        fp_rule = per_rule_false_positives.get(rule_id, 0)
        fn_rule = max(0, expected_rule - tp_rule)
        precision_rule = _ratio(tp_rule, tp_rule + fp_rule)
        recall_rule = _ratio(tp_rule, tp_rule + fn_rule)
        f1_rule = (
            round(2 * precision_rule * recall_rule / (precision_rule + recall_rule), 4)
            if precision_rule is not None
            and recall_rule is not None
            and (precision_rule + recall_rule)
            else None
        )
        per_rule[rule_id] = {
            "expected": expected_rule,
            "true_positives": tp_rule,
            "false_positives": fp_rule,
            "false_negatives": fn_rule,
            "precision": precision_rule,
            "recall": recall_rule,
            "f1": f1_rule,
        }

    benign_metrics = _benign_window_metrics(
        labels,
        alerts,
        benign,
        dataset_start=dataset_start,
        dataset_end=dataset_end,
        window_minutes=benign_window_minutes,
    )
    return {
        "labels_total": len(labels),
        "expected_episodes": result.expected_episodes,
        "alerts_total": len(alerts),
        "unmatched_alerts": len(result.unmatched_alerts),
        "true_positives": true_positives,
        "false_positives": false_positives,
        "false_negatives": false_negatives,
        "precision": precision,
        "recall": recall,
        "f1": f1,
        "scenario_coverage": _ratio(covered, len(labels)),
        "related_unexpected_alerts": len(related),
        "benign_window_unexpected_alerts": len(benign),
        "benign_window_fpr": benign_metrics,
        "alerts_by_rule": dict(sorted(alerts_by_rule.items())),
        "per_rule": per_rule,
        "coverage_by_type": {
            scenario_type: {
                "matched": type_matched.get(scenario_type, 0),
                "total": total,
                "ratio": _ratio(type_matched.get(scenario_type, 0), total),
            }
            for scenario_type, total in sorted(type_totals.items())
        },
        "scenarios": scenarios,
    }


def compute_e2(
    labels: list[dict[str, Any]],
    alerts: list[dict[str, Any]],
    incidents: list[dict[str, Any]],
    *,
    tolerance_seconds: int = DEFAULT_TOLERANCE_SECONDS,
) -> dict[str, Any]:
    assignment = assign_alerts(labels, alerts, tolerance_seconds=tolerance_seconds)
    alert_label: dict[int, str] = {
        alert_index: str(labels[label_index].get("scenario_id"))
        for alert_index, label_index in assignment.items()
    }
    alert_index_by_id: dict[str, int] = {
        str(alert.get("alert_id")): index for index, alert in enumerate(alerts)
    }

    incident_rows: list[dict[str, Any]] = []
    total_alerts_in_incidents = 0
    purity_numerator = 0
    multi_alert_incidents = 0
    overmerged_incidents = 0
    for incident in incidents:
        incident_id = str(incident.get("incident_id"))
        alert_ids = [str(item) for item in incident.get("alert_ids") or []]
        scenario_ids: list[str] = []
        for alert_id in alert_ids:
            index = alert_index_by_id.get(alert_id)
            described = alert_label.get(index) if index is not None else None
            if described is not None:
                scenario_ids.append(described)
        counts: dict[str, int] = {}
        for scenario_id in scenario_ids:
            counts[scenario_id] = counts.get(scenario_id, 0) + 1
        dominant = max(counts, key=lambda key: (counts[key], key)) if counts else None
        matched_count = counts.get(dominant, 0) if dominant is not None else 0
        overmerged = len(set(counts)) >= 2
        if overmerged:
            overmerged_incidents += 1
        total_alerts_in_incidents += len(alert_ids)
        purity_numerator += matched_count
        if len(alert_ids) > 1:
            multi_alert_incidents += 1
        incident_rows.append(
            {
                "incident_id": incident_id,
                "alert_count": len(alert_ids),
                "scenarios": sorted(counts),
                "dominant_scenario": dominant,
                "purity": _ratio(matched_count, len(alert_ids)),
                "overmerged": overmerged,
            }
        )

    scenario_to_incidents: dict[str, set[str]] = {}
    for alert in alerts:
        alert_id = str(alert.get("alert_id"))
        index = alert_index_by_id.get(alert_id)
        if index is None:
            continue
        label_index = assignment.get(index)
        if label_index is None:
            continue
        scenario_id = str(labels[label_index].get("scenario_id"))
        incident_id = alert.get("incident_id")
        if isinstance(incident_id, str) and incident_id:
            scenario_to_incidents.setdefault(scenario_id, set()).add(incident_id)

    scenarios_single_incident = sum(
        1 for incident_ids in scenario_to_incidents.values() if len(incident_ids) == 1
    )
    scenarios_with_alerts = len(scenario_to_incidents)
    chain_ids = {
        str(label.get("scenario_id"))
        for label in labels
        if label.get("scenario_type") == "multi_stage_chain"
    }
    chain_linked = bool(chain_ids) and all(
        len(scenario_to_incidents.get(scenario_id, set())) == 1 for scenario_id in chain_ids
    )

    return {
        "alerts_total": len(alerts),
        "incidents_total": len(incidents),
        "alert_to_incident_reduction": (
            round(len(alerts) / len(incidents), 4) if incidents else None
        ),
        "multi_alert_incidents": multi_alert_incidents,
        "grouping_purity": _ratio(purity_numerator, total_alerts_in_incidents),
        "overmerged_incidents": overmerged_incidents,
        "overmerge_rate": _ratio(overmerged_incidents, len(incidents)),
        "scenarios_with_alerts": scenarios_with_alerts,
        "scenarios_single_incident": scenarios_single_incident,
        "scenarios_single_incident_ratio": _ratio(
            scenarios_single_incident, scenarios_with_alerts
        ),
        "chain_linked_to_single_incident": chain_linked,
        "incidents": sorted(incident_rows, key=lambda row: row["incident_id"]),
    }
