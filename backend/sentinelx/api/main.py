from __future__ import annotations

import asyncio
import logging
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager, suppress
from pathlib import Path
from typing import Any

from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse

from sentinelx.api.routes.alerts import router as alerts_router
from sentinelx.api.routes.auth import router as auth_router
from sentinelx.api.routes.eval import router as eval_router
from sentinelx.api.routes.events import router as events_router
from sentinelx.api.routes.incidents import router as incidents_router
from sentinelx.api.routes.ingest import router as ingest_router
from sentinelx.api.routes.rules import router as rules_router
from sentinelx.api.routes.stats import router as stats_router
from sentinelx.api.routes.system import router as system_router
from sentinelx.config import Settings, get_settings
from sentinelx.correlation.correlator import Correlator
from sentinelx.db.client import close_client, get_db
from sentinelx.db.repositories import (
    AlertRepository,
    EventRepository,
    FeedRepository,
    IncidentRepository,
)
from sentinelx.detection.engine import DetectionEngine
from sentinelx.detection.loader import load_rules
from sentinelx.enrichment.enricher import Enricher
from sentinelx.enrichment.feeds import FeedProvider
from sentinelx.enrichment.geoip import GeoIPProvider
from sentinelx.pipeline.consumer import Consumer
from sentinelx.pipeline.metrics import Metrics
from sentinelx.pipeline.processor import AlertProcessor
from sentinelx.pipeline.queue import EventQueue
from sentinelx.pipeline.warm_start import run_warm_start
from sentinelx.risk.scoring import RiskConfig
from sentinelx.security.rbac import authenticate_request

logger = logging.getLogger("sentinelx.api")


def _rules_path(value: str) -> Path:
    path = Path(value)
    if path.is_dir():
        return path
    fallback = Path(__file__).resolve().parents[3] / "rules"
    return fallback if fallback.is_dir() else path


def _build_engine(settings: Settings) -> DetectionEngine:
    rules = load_rules(_rules_path(settings.rules_dir))
    return DetectionEngine(
        rules,
        grace_seconds=settings.grace_period_seconds,
        key_cap=settings.detection_key_cap,
        evidence_event_cap=settings.evidence_event_cap,
        evidence_snapshot_cap=settings.evidence_snapshot_cap,
    )


def _build_processor(
    settings: Settings, metrics: Metrics, engine: DetectionEngine
) -> AlertProcessor:
    db = get_db(settings)
    risk = RiskConfig.from_settings(settings)
    enricher = Enricher(
        GeoIPProvider(settings.geoip_city_db, settings.geoip_asn_db),
        FeedProvider(FeedRepository(db)),
    )
    correlator = Correlator(
        alerts=AlertRepository(db),
        incidents=IncidentRepository(db),
        risk_config=risk,
        window_seconds=settings.correlation_window_seconds,
    )
    return AlertProcessor(
        alerts=AlertRepository(db),
        metrics=metrics,
        rules=engine.rules,
        risk_config=risk,
        enricher=enricher,
        correlator=correlator,
    )


@asynccontextmanager
async def lifespan(app: FastAPI) -> AsyncIterator[None]:
    settings: Settings = app.state.settings
    if settings.warm_start_enabled:
        try:
            processed = await run_warm_start(
                engine=app.state.engine,
                events=EventRepository(get_db(settings)),
                handler=app.state.processor,
            )
            logger.info("warm start replayed %s events", processed)
        except Exception:  # noqa: BLE001 - DB may start after the API container
            logger.exception("warm start failed; continuing without replay")

    consumer = Consumer(
        queue=app.state.queue,
        engine=app.state.engine,
        handler=app.state.processor,
    )
    task = asyncio.create_task(consumer.run(), name="sentinelx-consumer")
    app.state.consumer_task = task
    try:
        yield
    finally:
        task.cancel()
        with suppress(asyncio.CancelledError):
            await task
        await close_client()


def create_app() -> FastAPI:
    settings = get_settings()
    engine = _build_engine(settings)
    app = FastAPI(title="SentinelX Light", version="0.1.0", lifespan=lifespan)
    app.state.settings = settings
    app.state.rules = engine.rules
    app.state.engine = engine
    app.state.queue = EventQueue(settings.queue_size)
    app.state.metrics = Metrics()
    app.state.processor = _build_processor(settings, app.state.metrics, engine)

    app.add_middleware(
        CORSMiddleware,
        allow_origins=[settings.cors_origin],
        allow_credentials=True,
        allow_methods=["GET", "POST", "PATCH", "OPTIONS"],
        allow_headers=["Content-Type", "X-Requested-With", "X-Agent-Key"],
    )

    @app.middleware("http")
    async def security_middleware(request: Request, call_next: Any) -> Any:
        settings = request.app.state.settings
        request.state.user = authenticate_request(
            request,
            secret=settings.jwt_secret,
            issuer=settings.jwt_issuer,
            audience=settings.jwt_audience,
            cookie_name=settings.cookie_name,
        )
        if request.method not in {"GET", "HEAD", "OPTIONS"}:
            path = request.url.path
            # Agent ingest uses X-Agent-Key (M1+).
            # CSRF header/origin enforced for browser-facing routes.
            if not path.startswith("/api/v1/ingest"):
                origin = request.headers.get("origin")
                xrw = request.headers.get("x-requested-with")
                if origin != settings.cors_origin or xrw != "sentinelx":
                    return JSONResponse(
                        status_code=403,
                        content={"detail": "CSRF validation failed"},
                    )
        response = await call_next(request)
        return response

    @app.exception_handler(Exception)
    async def unhandled_exception_handler(request: Request, exc: Exception) -> JSONResponse:
        return JSONResponse(status_code=500, content={"detail": "Internal server error"})

    app.include_router(system_router, prefix="/api/v1")
    app.include_router(auth_router, prefix="/api/v1")
    app.include_router(ingest_router, prefix="/api/v1")
    app.include_router(alerts_router, prefix="/api/v1")
    app.include_router(events_router, prefix="/api/v1")
    app.include_router(incidents_router, prefix="/api/v1")
    app.include_router(rules_router, prefix="/api/v1")
    app.include_router(stats_router, prefix="/api/v1")
    app.include_router(eval_router, prefix="/api/v1")
    return app


app = create_app()
