"""Shared pipeline harness for the evaluation scripts.

The harness drives the *real* production components (parsers, detection engine,
enricher, correlator, alert processor) in-process. Evaluation data is written to
``eval_*`` collections inside the application database (the app Mongo user is
scoped to a single database), so the live ``alerts``/``incidents`` collections
are never touched. Only the small summary document is written to ``eval_runs``
for the dashboard.
"""

from __future__ import annotations

import csv
import hashlib
import json
import os
import platform
import shutil
import subprocess
import sys
import tempfile
import time
from dataclasses import dataclass
from datetime import UTC, datetime
from importlib import metadata
from pathlib import Path
from typing import Any

from pymongo import ASCENDING, DESCENDING, IndexModel

from datasets.generator.generate import generate
from sentinelx.collectors.base import ParseContext
from sentinelx.collectors.linux_auth import LinuxAuthParser
from sentinelx.collectors.windows import WindowsParser
from sentinelx.config import Settings
from sentinelx.correlation.correlator import Correlator
from sentinelx.db.client import close_client, get_db
from sentinelx.db.repositories import (
    AlertRepository,
    FeedRepository,
    IncidentRepository,
)
from sentinelx.detection.engine import DetectionEngine
from sentinelx.detection.loader import load_rules
from sentinelx.enrichment.enricher import Enricher
from sentinelx.enrichment.feeds import FeedProvider
from sentinelx.enrichment.geoip import GeoIPProvider
from sentinelx.pipeline.metrics import Metrics
from sentinelx.pipeline.processor import AlertProcessor
from sentinelx.risk.scoring import RiskConfig

EVAL_PREFIX = "eval_"
EVAL_COLLECTIONS = ("events", "alerts", "incidents", "feed_indicators", "parse_failures")


class EvalDatabase:
    """Duck-typed database exposing ``eval_*`` collections under production names."""

    def __init__(self, db: Any) -> None:
        self.events = db[f"{EVAL_PREFIX}events"]
        self.alerts = db[f"{EVAL_PREFIX}alerts"]
        self.incidents = db[f"{EVAL_PREFIX}incidents"]
        self.feed_indicators = db[f"{EVAL_PREFIX}feed_indicators"]
        self.parse_failures = db[f"{EVAL_PREFIX}parse_failures"]


@dataclass
class ParsedDataset:
    seed: int
    dataset_id: str
    labels: list[dict[str, Any]]
    events: list[dict[str, Any]]
    linux_lines: int
    windows_lines: int
    parse_failures: int
    manifest: dict[str, Any]
    manifest_hash: str


@dataclass
class PipelineResult:
    alerts: list[dict[str, Any]]
    incidents: list[dict[str, Any]]
    events_inserted: int
    alerts_returned: int
    incidents_created: int
    elapsed_seconds: float


def resolve_rules_dir(value: str) -> Path:
    path = Path(value)
    if path.is_dir():
        return path
    fallback = Path(__file__).resolve().parents[1] / "rules"
    return fallback if fallback.is_dir() else path


def _json_hash(value: Any) -> str:
    payload = json.dumps(value, indent=2, sort_keys=True, default=str)
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()[:16]


def parse_dataset(seed: int, out_dir: Path) -> ParsedDataset:
    manifest = generate(seed, out_dir)
    dataset_id = str(manifest["dataset_id"])

    linux_path = out_dir / str(manifest["files"]["linux"])
    windows_path = out_dir / str(manifest["files"]["windows"])
    labels_path = out_dir / str(manifest["files"]["labels"])

    linux_lines = [
        line for line in linux_path.read_text(encoding="utf-8").splitlines() if line.strip()
    ]
    windows_lines = [
        line for line in windows_path.read_text(encoding="utf-8").splitlines() if line.strip()
    ]
    labels = json.loads(labels_path.read_text(encoding="utf-8"))

    linux_ctx = ParseContext(
        source="linux_auth",
        hostname="linux-host-01",
        default_tz="UTC",
        default_year=2026,
        dataset_id=dataset_id,
    )
    windows_ctx = ParseContext(
        source="windows",
        hostname="win-host-01",
        default_tz="UTC",
        default_year=2026,
        dataset_id=dataset_id,
    )

    events: list[dict[str, Any]] = []
    failures = 0
    linux_parser = LinuxAuthParser()
    for line in linux_lines:
        parsed = linux_parser.parse({"line": line}, linux_ctx)
        if parsed is None:
            failures += 1
            continue
        events.append(parsed.model_dump())
    windows_parser = WindowsParser()
    for line in windows_lines:
        payload = json.loads(line)
        parsed = windows_parser.parse(
            {"json": payload, "raw_json": json.dumps(payload)}, windows_ctx
        )
        if parsed is None:
            failures += 1
            continue
        events.append(parsed.model_dump())

    events.sort(key=lambda event: (event["timestamp"], event["event_id"]))
    return ParsedDataset(
        seed=seed,
        dataset_id=dataset_id,
        labels=list(labels),
        events=events,
        linux_lines=len(linux_lines),
        windows_lines=len(windows_lines),
        parse_failures=failures,
        manifest=manifest,
        manifest_hash=_json_hash(manifest),
    )


async def _ensure_eval_indexes(db: EvalDatabase) -> None:
    """Mirror the production indexes used by E4 query-latency measurements."""
    await db.events.create_indexes(
        [
            IndexModel([("dedup_hash", ASCENDING)], unique=True, name="eval_uniq_dedup"),
            IndexModel([("timestamp", ASCENDING)], name="eval_timestamp"),
            IndexModel([("ingested_at", ASCENDING)], name="eval_ingested"),
        ]
    )
    await db.alerts.create_indexes(
        [
            IndexModel([("dedup_key", ASCENDING)], unique=True, name="eval_uniq_dedup_key"),
            IndexModel([("alert_id", ASCENDING)], unique=True, name="eval_uniq_alert_id"),
            IndexModel([("created_at", DESCENDING)], name="eval_created_at"),
            IndexModel(
                [("status", ASCENDING), ("created_at", DESCENDING)], name="eval_status_created"
            ),
        ]
    )
    await db.incidents.create_indexes(
        [
            IndexModel(
                [("status", ASCENDING), ("risk.score", DESCENDING)], name="eval_status_risk"
            ),
            IndexModel([("last_activity", DESCENDING)], name="eval_last_activity"),
            IndexModel([("alert_ids", ASCENDING)], name="eval_alert_ids"),
        ]
    )
    await db.feed_indicators.create_indexes(
        [
            IndexModel(
                [("type", ASCENDING), ("value", ASCENDING), ("source", ASCENDING)],
                unique=True,
                name="eval_uniq_indicator",
            )
        ]
    )


async def reset_eval_database(settings: Settings) -> EvalDatabase:
    """Drop the eval collections and recreate the indexes used for timing."""
    base = get_db(settings)
    existing = set(await base.list_collection_names())
    for name in EVAL_COLLECTIONS:
        target = f"{EVAL_PREFIX}{name}"
        if target in existing:
            await base[target].drop()
    db = EvalDatabase(base)
    await _ensure_eval_indexes(db)
    return db


async def run_pipeline(
    *,
    dataset: ParsedDataset,
    settings: Settings,
) -> PipelineResult:
    db = await reset_eval_database(settings)

    inserted = 0
    if dataset.events:
        result = await db.events.insert_many(dataset.events, ordered=False)
        inserted = len(result.inserted_ids)

    rules = load_rules(resolve_rules_dir(settings.rules_dir))
    engine = DetectionEngine(
        rules,
        grace_seconds=settings.grace_period_seconds,
        key_cap=settings.detection_key_cap,
        evidence_event_cap=settings.evidence_event_cap,
        evidence_snapshot_cap=settings.evidence_snapshot_cap,
    )
    risk = RiskConfig.from_settings(settings)
    alerts_repo = AlertRepository(db)  # type: ignore[arg-type]
    incidents_repo = IncidentRepository(db)  # type: ignore[arg-type]
    processor = AlertProcessor(
        alerts=alerts_repo,
        metrics=Metrics(),
        rules=engine.rules,
        risk_config=risk,
        enricher=Enricher(
            GeoIPProvider(settings.geoip_city_db, settings.geoip_asn_db),
            FeedProvider(FeedRepository(db)),  # type: ignore[arg-type]
        ),
        correlator=Correlator(
            alerts=alerts_repo,
            incidents=incidents_repo,
            risk_config=risk,
            window_seconds=settings.correlation_window_seconds,
        ),
    )

    started = time.perf_counter()
    for event in dataset.events:
        for alert in engine.process(event):
            await processor.process(alert)
    elapsed = time.perf_counter() - started

    alerts = [doc async for doc in db.alerts.find({})]
    incidents = [doc async for doc in db.incidents.find({})]
    for doc in alerts:
        doc.pop("_id", None)
    for doc in incidents:
        doc.pop("_id", None)

    return PipelineResult(
        alerts=alerts,
        incidents=incidents,
        events_inserted=inserted,
        alerts_returned=len(alerts),
        incidents_created=len(incidents),
        elapsed_seconds=round(elapsed, 4),
    )


def _cgroup_value(*paths: str) -> str | None:
    for candidate in paths:
        path = Path(candidate)
        if path.is_file():
            try:
                value = path.read_text(encoding="utf-8").strip()
            except OSError:
                continue
            if value and value != "max":
                return value
    return None


def hardware_info() -> dict[str, Any]:
    cpu_model = None
    cpuinfo = Path("/proc/cpuinfo")
    if cpuinfo.is_file():
        for line in cpuinfo.read_text(encoding="utf-8", errors="replace").splitlines():
            if line.lower().startswith("model name"):
                cpu_model = line.split(":", 1)[1].strip()
                break
    in_container = Path("/.dockerenv").exists() or Path("/run/.containerenv").exists()
    memory_limit = _cgroup_value(
        "/sys/fs/cgroup/memory.max", "/sys/fs/cgroup/memory/memory.limit_in_bytes"
    )
    cpu_quota = _cgroup_value(
        "/sys/fs/cgroup/cpu.max", "/sys/fs/cgroup/cpu/cpu.cfs_quota_us"
    )
    cpu_period = _cgroup_value(
        "/sys/fs/cgroup/cpu.max", "/sys/fs/cgroup/cpu/cpu.cfs_period_us"
    )
    return {
        "platform": platform.platform(),
        "python": sys.version.split()[0],
        "cpu_count": os.cpu_count(),
        "cpu_model": cpu_model,
        "environment": "docker" if in_container else "host",
        "docker_limits": {
            "memory_limit_bytes": memory_limit,
            "cpu_quota": cpu_quota,
            "cpu_period": cpu_period,
        },
    }


def git_commit() -> str:
    for env_name in ("SENTINELX_GIT_COMMIT", "GIT_COMMIT", "GIT_SHA"):
        value = os.environ.get(env_name, "").strip()
        if value:
            return value[:12]
    git = shutil.which("git")
    if git is None:
        return "unavailable"
    try:
        result = subprocess.run(  # noqa: S603
            [git, "rev-parse", "HEAD"],
            capture_output=True,
            text=True,
            check=True,
            timeout=5,
        )
        return result.stdout.strip()[:12] or "unavailable"
    except (OSError, subprocess.SubprocessError):
        try:
            status = subprocess.run(  # noqa: S603
                [git, "status", "--porcelain"],
                capture_output=True,
                text=True,
                check=True,
                timeout=5,
            )
        except (OSError, subprocess.SubprocessError):
            return "unavailable"
        return "uncommitted" if status.stdout.strip() else "unavailable"


def library_versions() -> dict[str, str]:
    names = (
        "pymongo",
        "fastapi",
        "pydantic",
        "pydantic-settings",
        "httpx",
        "pyyaml",
        "pytest",
        "ruff",
        "mypy",
    )
    versions: dict[str, str] = {}
    for name in names:
        try:
            versions[name] = metadata.version(name)
        except metadata.PackageNotFoundError:
            versions[name] = "not-installed"
    return versions


def config_hash(settings: Settings) -> str:
    safe_settings = settings.model_dump(
        exclude={"jwt_secret", "mongo_uri", "jwt_issuer", "jwt_audience", "cookie_name"}
    )
    rules_dir = resolve_rules_dir(settings.rules_dir)
    rule_files = sorted(rules_dir.glob("*.yaml")) if rules_dir.is_dir() else []
    rules = {path.name: path.read_text(encoding="utf-8") for path in rule_files}
    return _json_hash({"settings": safe_settings, "rules": rules})


def build_run_doc(
    *,
    kind: str,
    dataset_id: str,
    seed: int,
    metrics: dict[str, Any],
    notes: str,
    settings: Settings,
    dataset_hash: str | None = None,
) -> dict[str, Any]:
    hardware = hardware_info()
    return {
        "run_id": f"{kind}-{dataset_id}",
        "kind": kind,
        "dataset_id": dataset_id,
        "seed": seed,
        "generated_at": datetime.now(UTC),
        "metrics": metrics,
        "hardware": hardware,
        "provenance": {
            "git_commit": git_commit(),
            "library_versions": library_versions(),
            "config_hash": config_hash(settings),
            "dataset_hash": dataset_hash,
            "dataset_id": dataset_id,
            "seed": seed,
            "hardware": hardware,
        },
        "notes": notes,
    }


async def store_run(run_doc: dict[str, Any], settings: Settings) -> None:
    db = get_db(settings)
    await db.eval_runs.update_one(
        {"run_id": run_doc["run_id"]}, {"$set": run_doc}, upsert=True
    )


async def finish(settings: Settings) -> None:
    await close_client()


def write_result(name: str, payload: dict[str, Any]) -> Path:
    results_dir = Path(__file__).resolve().parent / "results"
    results_dir.mkdir(parents=True, exist_ok=True)
    path = results_dir / name
    path.write_text(json.dumps(payload, indent=2, default=str), encoding="utf-8")
    return path


def write_csv(name: str, rows: list[dict[str, Any]]) -> Path:
    results_dir = Path(__file__).resolve().parent / "results"
    results_dir.mkdir(parents=True, exist_ok=True)
    path = results_dir / name
    fields = list(rows[0].keys()) if rows else []
    with path.open("w", newline="", encoding="utf-8") as handle:
        if rows:
            writer = csv.DictWriter(handle, fieldnames=fields)
            writer.writeheader()
            writer.writerows(rows)
    return path


def temporary_dir() -> tempfile.TemporaryDirectory[str]:
    return tempfile.TemporaryDirectory(prefix="sentinelx-eval-")
