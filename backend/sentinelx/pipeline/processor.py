from __future__ import annotations

from typing import Any, Protocol

from sentinelx.correlation.correlator import Correlator
from sentinelx.detection.models import Rule
from sentinelx.enrichment.enricher import Enricher
from sentinelx.enrichment.feeds import has_feed_match
from sentinelx.pipeline.metrics import Metrics
from sentinelx.risk.scoring import RiskConfig, alert_risk


class AlertSink(Protocol):
    async def upsert(self, alert: dict[str, Any]) -> bool: ...


class AlertHandler(Protocol):
    async def process(self, alert: dict[str, Any]) -> None: ...


class AlertProcessor:
    def __init__(
        self,
        *,
        alerts: AlertSink,
        metrics: Metrics,
        rules: list[Rule],
        risk_config: RiskConfig,
        enricher: Enricher | None = None,
        correlator: Correlator | None = None,
    ) -> None:
        self._alerts = alerts
        self._metrics = metrics
        self._rules = {rule.id: rule for rule in rules}
        self._risk = risk_config
        self._enricher = enricher
        self._correlator = correlator

    async def process(self, alert: dict[str, Any]) -> None:
        enrichment: dict[str, Any] = {}
        if self._enricher is not None:
            enrichment = await self._enricher.enrich(alert)
        alert["enrichment"] = enrichment

        rule = self._rules.get(str(alert.get("rule_id")))
        event_count = alert.get("event_count")
        alert["risk"] = alert_risk(
            severity=str(alert.get("severity", "")),
            confidence=str(alert.get("confidence", "medium")),
            rule_type=rule.type if rule is not None else "unknown",
            event_count=event_count if isinstance(event_count, int) else 0,
            threshold=rule.threshold if rule is not None else None,
            feed_match=has_feed_match(enrichment),
            config=self._risk,
        )

        if await self._alerts.upsert(alert):
            self._metrics.alerts_created += 1

        if self._correlator is not None:
            assignment = await self._correlator.assign(alert)
            if assignment.created:
                self._metrics.incidents_created += 1
