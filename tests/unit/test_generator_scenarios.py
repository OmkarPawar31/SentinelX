from __future__ import annotations

from datetime import datetime, timedelta
from pathlib import Path
from typing import Any

import pytest

from eval.harness import parse_dataset
from sentinelx.detection.engine import DetectionEngine
from sentinelx.detection.loader import load_rules

RULES_DIR = Path(__file__).resolve().parents[2] / "rules"
PAD = timedelta(seconds=120)


def _window(label: dict[str, Any]) -> tuple[datetime, datetime]:
    start = datetime.fromisoformat(str(label["start"]).replace("Z", "+00:00"))
    end = datetime.fromisoformat(str(label["end"]).replace("Z", "+00:00"))
    return start, end


def _overlaps(alert: dict[str, Any], start: datetime, end: datetime) -> bool:
    first = alert["first_event_at"]
    last = alert["last_event_at"]
    return first <= end + PAD and last >= start - PAD


@pytest.mark.parametrize("seed", [1337, 2024, 4242])
def test_generated_scenarios_trigger_expected_rules(seed: int, tmp_path: Path) -> None:
    dataset = parse_dataset(seed, tmp_path)
    engine = DetectionEngine(load_rules(RULES_DIR))

    unique: dict[str, dict[str, Any]] = {}
    for event in dataset.events:
        for alert in engine.process(event):
            unique[alert["alert_id"]] = alert

    for label in dataset.labels:
        start, end = _window(label)
        expected = set(label["expected_rule_ids"])
        matched = {
            alert["rule_id"]
            for alert in unique.values()
            if alert["rule_id"] in expected and _overlaps(alert, start, end)
        }
        assert matched == expected, (
            f"seed {seed} scenario {label['scenario_id']} produced {matched} "
            f"expected {expected}"
        )

    for alert in unique.values():
        related = any(
            alert["rule_id"] in label["expected_rule_ids"]
            and _overlaps(alert, *_window(label))
            for label in dataset.labels
        )
        assert related, f"seed {seed} produced unexpected alert {alert['rule_id']}"
