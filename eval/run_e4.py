from __future__ import annotations

import argparse
import asyncio
import hashlib
import json
import math
import statistics
import sys
import time
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any
from uuid import UUID, uuid5

_ROOT = Path(__file__).resolve().parents[1]
for _candidate in (_ROOT, _ROOT / "backend"):
    if _candidate.is_dir() and str(_candidate) not in sys.path:
        sys.path.insert(0, str(_candidate))

from eval.harness import (  # noqa: E402
    build_run_doc,
    finish,
    hardware_info,
    reset_eval_database,
    resolve_rules_dir,
    store_run,
    write_csv,
    write_result,
)
from sentinelx.config import Settings, get_settings  # noqa: E402
from sentinelx.correlation.correlator import Correlator  # noqa: E402
from sentinelx.db.repositories import (  # noqa: E402
    AlertRepository,
    FeedRepository,
    IncidentRepository,
    StatsRepository,
)
from sentinelx.detection.engine import DetectionEngine  # noqa: E402
from sentinelx.detection.loader import load_rules  # noqa: E402
from sentinelx.enrichment.enricher import Enricher  # noqa: E402
from sentinelx.enrichment.feeds import FeedProvider  # noqa: E402
from sentinelx.enrichment.geoip import GeoIPProvider  # noqa: E402
from sentinelx.pipeline.metrics import Metrics  # noqa: E402
from sentinelx.pipeline.processor import AlertProcessor  # noqa: E402
from sentinelx.risk.scoring import RiskConfig  # noqa: E402

EVENTS_PER_REPETITION = 1200
REPETITIONS = 3
DEFAULT_RATES = (100, 500, 1000)
OPTIONAL_RATE = 2000
NAMESPACE = UUID("d4e5f6a7-8192-4b3c-9d4e-5f60718293a4")


def _event_doc(index: int, base: datetime) -> dict[str, Any]:
    group = index % 20
    dedup = hashlib.sha256(f"e4|{index}".encode()).hexdigest()
    return {
        "event_id": str(uuid5(NAMESPACE, dedup)),
        "timestamp": base + timedelta(milliseconds=index * 10),
        "source": "linux_auth",
        "hostname": "perf-host-01",
        "event_type": "authentication_failure",
        "outcome": "failure",
        "user": "perf-user",
        "source_ip": f"203.0.113.{10 + group}",
        "dedup_hash": dedup,
        "fields": {"synthetic": True},
        "raw": None,
        "dataset_id": "synthetic-performance",
    }


def _percentile(values: list[float], fraction: float) -> float | None:
    if not values:
        return None
    ordered = sorted(values)
    position = (len(ordered) - 1) * fraction
    lower = math.floor(position)
    upper = math.ceil(position)
    if lower == upper:
        return round(ordered[lower], 2)
    value = ordered[lower] + (ordered[upper] - ordered[lower]) * (position - lower)
    return round(value, 2)


def _build_engine(settings: Settings) -> DetectionEngine:
    return DetectionEngine(
        load_rules(resolve_rules_dir(settings.rules_dir)),
        grace_seconds=settings.grace_period_seconds,
        key_cap=settings.detection_key_cap,
        evidence_event_cap=settings.evidence_event_cap,
        evidence_snapshot_cap=settings.evidence_snapshot_cap,
    )


def _build_processor(settings: Settings, db: Any) -> AlertProcessor:
    risk = RiskConfig.from_settings(settings)
    alerts = AlertRepository(db)  # type: ignore[arg-type]
    return AlertProcessor(
        alerts=alerts,
        metrics=Metrics(),
        rules=load_rules(resolve_rules_dir(settings.rules_dir)),
        risk_config=risk,
        enricher=Enricher(
            GeoIPProvider(settings.geoip_city_db, settings.geoip_asn_db),
            FeedProvider(FeedRepository(db)),  # type: ignore[arg-type]
        ),
        correlator=Correlator(
            alerts=alerts,
            incidents=IncidentRepository(db),  # type: ignore[arg-type]
            risk_config=risk,
            window_seconds=settings.correlation_window_seconds,
        ),
    )


async def _replay_once(settings: Settings, rate: int, repetition: int) -> dict[str, Any]:
    db = await reset_eval_database(settings)
    base = datetime.now(UTC) - timedelta(minutes=1)
    engine = _build_engine(settings)
    processor = _build_processor(settings, db)
    warmup_events = min(200, EVENTS_PER_REPETITION // 5)
    ingested_by_event: dict[str, datetime] = {}
    index_by_event: dict[str, int] = {}
    latencies: list[float] = []
    alerts_created = 0
    interval = 1 / rate
    started = time.perf_counter()
    warmup_finished: float | None = None

    for index in range(EVENTS_PER_REPETITION):
        target = started + index * interval
        remaining = target - time.perf_counter()
        if remaining > 0:
            await asyncio.sleep(remaining)
        event = _event_doc(index, base)
        event["ingested_at"] = datetime.now(UTC)
        event_id = str(event["event_id"])
        ingested_by_event[event_id] = event["ingested_at"]
        index_by_event[event_id] = index
        await db.events.insert_one(event)
        for alert in engine.process(event):
            await processor.process(alert)
            alerts_created += 1
            evidence = [
                str(item)
                for item in alert.get("evidence_event_ids") or []
                if str(item) in ingested_by_event
            ]
            if not evidence:
                continue
            latest = max(evidence, key=lambda item: index_by_event[item])
            if index_by_event[latest] < warmup_events:
                continue
            created = alert.get("created_at")
            ingested = ingested_by_event[latest]
            if isinstance(created, datetime):
                latencies.append((created - ingested).total_seconds() * 1000)
        if index + 1 == warmup_events:
            warmup_finished = time.perf_counter()

    finished = time.perf_counter()
    measured_start = warmup_finished if warmup_finished is not None else started
    measured_elapsed = max(finished - measured_start, 0.000001)
    measured_events = EVENTS_PER_REPETITION - warmup_events
    return {
        "repetition": repetition,
        "target_events_per_second": rate,
        "warmup_events": warmup_events,
        "measured_events": measured_events,
        "sustained_events_per_second": round(measured_events / measured_elapsed, 1),
        "elapsed_seconds": round(finished - started, 3),
        "alerts_created": alerts_created,
        "latency_samples": len(latencies),
        "p50_alert_latency_ms": _percentile(latencies, 0.5),
        "p95_alert_latency_ms": _percentile(latencies, 0.95),
        "_latencies": latencies,
    }


async def _database_only_insert(settings: Settings) -> dict[str, Any]:
    runs: list[dict[str, Any]] = []
    for repetition in range(1, REPETITIONS + 1):
        db = await reset_eval_database(settings)
        started = time.perf_counter()
        inserted = 0
        for start in range(0, 10_000, 1000):
            base = datetime.now(UTC) - timedelta(minutes=1)
            batch = [_event_doc(index, base) for index in range(start, start + 1000)]
            result = await db.events.insert_many(batch, ordered=False)
            inserted += len(result.inserted_ids)
        elapsed = max(time.perf_counter() - started, 0.000001)
        runs.append(
            {
                "repetition": repetition,
                "events": inserted,
                "seconds": round(elapsed, 3),
                "events_per_second": round(inserted / elapsed, 1),
            }
        )
    rates = [run["events_per_second"] for run in runs]
    return {
        "batch_size": 1000,
        "repetitions": REPETITIONS,
        "runs": runs,
        "median_events_per_second": round(statistics.median(rates), 1),
        "min_events_per_second": round(min(rates), 1),
        "max_events_per_second": round(max(rates), 1),
    }


async def _time_queries(settings: Settings) -> dict[str, float]:
    db = await reset_eval_database(settings)
    alerts_repo = AlertRepository(db)  # type: ignore[arg-type]
    incidents_repo = IncidentRepository(db)  # type: ignore[arg-type]
    stats_repo = StatsRepository(db)  # type: ignore[arg-type]
    now = datetime.now(UTC)

    async def measure(factory: Any) -> float:
        await factory()
        samples: list[float] = []
        for _ in range(3):
            started = time.perf_counter()
            await factory()
            samples.append((time.perf_counter() - started) * 1000)
        return round(statistics.median(samples), 2)

    return {
        "alerts_list": await measure(
            lambda: alerts_repo.list_page(
                status=None,
                severity=None,
                rule_id=None,
                start=None,
                end=None,
                limit=50,
                after=None,
            )
        ),
        "incidents_list": await measure(
            lambda: incidents_repo.list_page(status=None, limit=50, after=None)
        ),
        "stats_overview": await measure(
            lambda: stats_repo.overview(since=now - timedelta(hours=24), hours=24)
        ),
    }


async def run(include_optional_rate: bool = False) -> dict[str, Any]:
    settings = get_settings()
    rates = list(DEFAULT_RATES)
    if include_optional_rate:
        rates.append(OPTIONAL_RATE)
    rate_summaries: list[dict[str, Any]] = []
    all_runs: list[dict[str, Any]] = []
    all_latencies: list[float] = []
    for rate in rates:
        runs = [
            await _replay_once(settings, rate, repetition)
            for repetition in range(1, REPETITIONS + 1)
        ]
        latencies = [value for run_doc in runs for value in run_doc.pop("_latencies")]
        all_latencies.extend(latencies)
        all_runs.extend(runs)
        rate_summaries.append(
            {
                "target_events_per_second": rate,
                "repetitions": REPETITIONS,
                "warmup_events": runs[0]["warmup_events"],
                "events_per_repetition": EVENTS_PER_REPETITION,
                "sustained_events_per_second": round(
                    statistics.median([item["sustained_events_per_second"] for item in runs]), 1
                ),
                "alerts_created": sum(item["alerts_created"] for item in runs),
                "latency_samples": len(latencies),
                "p50_alert_latency_ms": _percentile(latencies, 0.5),
                "p95_alert_latency_ms": _percentile(latencies, 0.95),
                "runs": runs,
            }
        )

    database_only = await _database_only_insert(settings)
    query_latency = await _time_queries(settings)
    hardware = hardware_info()
    metrics: dict[str, Any] = {
        "rates": rate_summaries,
        "repetitions": REPETITIONS,
        "events_per_repetition": EVENTS_PER_REPETITION,
        "whole_pipeline": {
            "latency_samples": len(all_latencies),
            "p50_alert_latency_ms": _percentile(all_latencies, 0.5),
            "p95_alert_latency_ms": _percentile(all_latencies, 0.95),
        },
        "database_only_insert": database_only,
        "query_latency_ms": query_latency,
        "docker_limits": hardware["docker_limits"],
    }
    dataset_hash = hashlib.sha256(
        json.dumps({"rates": rates, "events": EVENTS_PER_REPETITION}, sort_keys=True).encode()
    ).hexdigest()[:16]
    run_doc = build_run_doc(
        kind="E4",
        dataset_id="synthetic-performance",
        seed=0,
        metrics=metrics,
        notes=(
            "Whole-pipeline replays are paced at the target rates with the first "
            "200 events discarded as warm-up; latency is measured from event "
            "ingested_at to alert created_at. Database-only insert_many uses "
            "batches of 1,000 and is reported separately."
        ),
        settings=settings,
        dataset_hash=dataset_hash,
    )
    await store_run(run_doc, settings)
    write_result("e4_performance.json", run_doc)
    write_csv("e4_rates.csv", rate_summaries)
    write_csv("e4_repetitions.csv", all_runs)
    write_csv("e4_database_only.csv", database_only["runs"])
    write_csv(
        "e4_query_latency.csv",
        [{"query": name, "p50_ms": value} for name, value in query_latency.items()],
    )
    await finish(settings)
    return metrics


def _print(metrics: dict[str, Any]) -> None:
    print("== E4 performance ==")
    for rate in metrics["rates"]:
        print(
            f"target {rate['target_events_per_second']}/s: "
            f"sustained {rate['sustained_events_per_second']}/s "
            f"p50={rate['p50_alert_latency_ms']}ms "
            f"p95={rate['p95_alert_latency_ms']}ms "
            f"samples={rate['latency_samples']}"
        )
    database = metrics["database_only_insert"]
    print(
        f"database-only: {database['median_events_per_second']}/s "
        f"({database['batch_size']}-event batches)"
    )
    print(f"query latency: {metrics['query_latency_ms']}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Run E4 performance evaluation")
    parser.add_argument(
        "--include-2000",
        action="store_true",
        help="Include the optional 2,000 events/second replay",
    )
    args = parser.parse_args()
    _print(asyncio.run(run(include_optional_rate=args.include_2000)))
