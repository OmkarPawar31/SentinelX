from __future__ import annotations

from sentinelx.config import get_settings
from sentinelx.risk.scoring import RiskConfig, alert_risk, incident_risk, risk_band


def _config() -> RiskConfig:
    return RiskConfig.from_settings(get_settings())


def _factor(alert: dict[str, object], name: str) -> int:
    factors = alert["factors"]
    assert isinstance(factors, list)
    for factor in factors:
        if factor["name"] == name:
            return int(factor["value"])
    raise AssertionError(f"missing factor {name}")


def test_alert_risk_golden_threshold_values() -> None:
    result = alert_risk(
        severity="medium",
        confidence="medium",
        rule_type="threshold",
        event_count=10,
        threshold=8,
        feed_match=False,
        config=_config(),
    )
    assert result["score"] == 41
    assert _factor(result, "base_severity") == 40
    assert _factor(result, "rule_confidence") == 0
    assert _factor(result, "volume") == 1


def test_feed_match_and_confidence_raise_score() -> None:
    result = alert_risk(
        severity="high",
        confidence="high",
        rule_type="threshold",
        event_count=16,
        threshold=8,
        feed_match=True,
        config=_config(),
    )
    assert result["score"] == 82
    assert _factor(result, "rule_confidence") == 5
    assert _factor(result, "volume") == 2
    assert _factor(result, "threat_intel_feed") == 15
    assert risk_band(int(result["score"]), _config()) == "critical"


def test_volume_never_below_zero_and_score_is_clamped() -> None:
    low = alert_risk(
        severity="low",
        confidence="low",
        rule_type="threshold",
        event_count=1,
        threshold=8,
        feed_match=False,
        config=_config(),
    )
    assert low["score"] == 10
    assert _factor(low, "volume") == 0

    capped = alert_risk(
        severity="critical",
        confidence="high",
        rule_type="threshold",
        event_count=100000,
        threshold=1,
        feed_match=True,
        config=_config(),
    )
    assert capped["score"] == 100
    assert _factor(capped, "volume") == 10


def test_non_threshold_rules_have_no_volume_factor() -> None:
    result = alert_risk(
        severity="high",
        confidence="high",
        rule_type="sequence",
        event_count=6,
        threshold=None,
        feed_match=False,
        config=_config(),
    )
    assert result["score"] == 65
    assert all(factor["name"] != "volume" for factor in result["factors"])


def test_incident_risk_uses_max_alert_and_tactic_diversity() -> None:
    result = incident_risk(
        alert_scores=[65, 60, 40],
        tactics=["credential-access", "execution", "persistence"],
        config=_config(),
    )
    assert result["score"] == 75
    assert _factor(result, "max_alert_risk") == 65
    assert _factor(result, "tactic_diversity") == 10

    capped = incident_risk(
        alert_scores=[90],
        tactics=["a", "b", "c", "d", "e"],
        config=_config(),
    )
    assert capped["score"] == 100
    assert _factor(capped, "tactic_diversity") == 15


def test_risk_bands() -> None:
    config = _config()
    assert risk_band(80, config) == "critical"
    assert risk_band(79, config) == "high"
    assert risk_band(60, config) == "high"
    assert risk_band(59, config) == "medium"
    assert risk_band(40, config) == "medium"
    assert risk_band(39, config) == "low"
