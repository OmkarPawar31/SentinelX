from __future__ import annotations

import math
from collections.abc import Sequence
from dataclasses import dataclass
from typing import Any

from sentinelx.config import Settings

_SEVERITY_DEFAULTS = {"low": 20, "medium": 40, "high": 60, "critical": 80}
_CONFIDENCE_DEFAULTS = {"low": -10, "medium": 0, "high": 5}


def _clamp(score: int) -> int:
    return max(0, min(100, score))


@dataclass(frozen=True)
class RiskConfig:
    severity: dict[str, int]
    confidence: dict[str, int]
    volume_factor: int
    volume_cap: int
    feed_match: int
    tactic_bonus: int
    tactic_bonus_cap: int
    band_critical: int
    band_high: int
    band_medium: int

    @classmethod
    def from_settings(cls, settings: Settings) -> RiskConfig:
        return cls(
            severity={
                "low": settings.risk_severity_low,
                "medium": settings.risk_severity_medium,
                "high": settings.risk_severity_high,
                "critical": settings.risk_severity_critical,
            },
            confidence={
                "low": settings.risk_confidence_low,
                "medium": settings.risk_confidence_medium,
                "high": settings.risk_confidence_high,
            },
            volume_factor=settings.risk_volume_factor,
            volume_cap=settings.risk_volume_cap,
            feed_match=settings.risk_feed_match,
            tactic_bonus=settings.risk_tactic_bonus,
            tactic_bonus_cap=settings.risk_tactic_bonus_cap,
            band_critical=settings.risk_band_critical,
            band_high=settings.risk_band_high,
            band_medium=settings.risk_band_medium,
        )


def default_risk_config() -> RiskConfig:
    return RiskConfig(
        severity=dict(_SEVERITY_DEFAULTS),
        confidence=dict(_CONFIDENCE_DEFAULTS),
        volume_factor=2,
        volume_cap=10,
        feed_match=15,
        tactic_bonus=5,
        tactic_bonus_cap=15,
        band_critical=80,
        band_high=60,
        band_medium=40,
    )


def alert_risk(
    *,
    severity: str,
    confidence: str,
    rule_type: str,
    event_count: int,
    threshold: int | None,
    feed_match: bool,
    config: RiskConfig,
) -> dict[str, Any]:
    factors: list[dict[str, Any]] = []
    base = config.severity.get(severity, 0)
    factors.append(
        {
            "name": "base_severity",
            "value": base,
            "reason": f"Severity {severity} contributes {base}.",
        }
    )
    confidence_value = config.confidence.get(confidence, 0)
    factors.append(
        {
            "name": "rule_confidence",
            "value": confidence_value,
            "reason": f"Rule confidence {confidence} contributes {confidence_value}.",
        }
    )

    if rule_type == "threshold" and threshold is not None and threshold > 0:
        ratio = max(event_count, 1) / threshold
        volume = max(0, int(round(config.volume_factor * math.log2(ratio))))
        volume = min(config.volume_cap, volume)
        factors.append(
            {
                "name": "volume",
                "value": volume,
                "reason": (
                    f"{event_count} events against threshold {threshold} "
                    f"contributes {volume}."
                ),
            }
        )

    if feed_match:
        factors.append(
            {
                "name": "threat_intel_feed",
                "value": config.feed_match,
                "reason": "Source IP matched a local threat-intel feed.",
            }
        )

    score = _clamp(sum(int(factor["value"]) for factor in factors))
    return {"score": score, "factors": factors}


def incident_risk(
    *, alert_scores: Sequence[int], tactics: Sequence[str], config: RiskConfig
) -> dict[str, Any]:
    max_alert = max((int(score) for score in alert_scores), default=0)
    distinct_tactics = len(set(tactics))
    bonus = min(
        config.tactic_bonus_cap,
        config.tactic_bonus * max(0, distinct_tactics - 1),
    )
    score = _clamp(max_alert + bonus)
    factors: list[dict[str, Any]] = [
        {
            "name": "max_alert_risk",
            "value": max_alert,
            "reason": f"Highest linked alert score is {max_alert}.",
        },
        {
            "name": "tactic_diversity",
            "value": bonus,
            "reason": (
                f"{distinct_tactics} distinct tactics add {bonus} "
                f"(cap {config.tactic_bonus_cap})."
            ),
        },
    ]
    return {"score": score, "factors": factors}


def risk_band(score: int, config: RiskConfig) -> str:
    if score >= config.band_critical:
        return "critical"
    if score >= config.band_high:
        return "high"
    if score >= config.band_medium:
        return "medium"
    return "low"
