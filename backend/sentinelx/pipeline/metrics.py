from __future__ import annotations

from dataclasses import dataclass


@dataclass
class Metrics:
    """In-memory counters exposed at /system/metrics (reset on restart)."""

    parsed: int = 0
    parse_failures: int = 0
    duplicates: int = 0
    alerts_created: int = 0
    incidents_created: int = 0

    def snapshot(
        self, *, queue_depth: int, late_events: int, key_cap_hits: int
    ) -> dict[str, int]:
        return {
            "parsed": self.parsed,
            "parse_failures": self.parse_failures,
            "duplicates": self.duplicates,
            "late_events": late_events,
            "queue_depth": queue_depth,
            "alerts_created": self.alerts_created,
            "incidents_created": self.incidents_created,
            "key_cap_hits": key_cap_hits,
        }
