"""Sentinel Nexus FastAPI v1 Application Entrypoint."""

from __future__ import annotations

import os
import time
from collections import defaultdict, deque
from contextlib import asynccontextmanager
from pathlib import Path
from typing import AsyncIterator

from fastapi import FastAPI, HTTPException, Request, Response
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse, PlainTextResponse
from fastapi.staticfiles import StaticFiles

from nexus_api.routers import (
    auth,
    findings,
    forecast,
    integrations,
    models_admin,
    plugins,
    projects,
    rules,
    scans,
    variants,
)
from nexus_core.events import event_bus
from nexus_core.logging import configure_logging
from nexus_core.settings import get_settings
from nexus_db.sqlite_store import db
from nexus_worker.scheduler import scan_scheduler

ROOT_DIR = Path(__file__).resolve().parents[3]


@asynccontextmanager
async def lifespan(_app: FastAPI) -> AsyncIterator[None]:
    configure_logging()
    integrations.apply_saved_llm_config(db)
    if os.environ.get("NEXUS_DISABLE_SCHEDULER", "false").lower() != "true":
        scan_scheduler.start()
    try:
        yield
    finally:
        scan_scheduler.stop()


def create_app() -> FastAPI:
    settings = get_settings()
    app = FastAPI(
        title="Sentinel Nexus API",
        version="2.0.0",
        description="ML-Guided AppSec Platform: Variant Discovery, Calibrated FP Triage, Forecast & Verified Fix",
        lifespan=lifespan,
    )

    allowed_origins = [o.strip() for o in settings.allowed_origins.split(",") if o.strip() and o.strip() != "*"]
    app.add_middleware(
        CORSMiddleware,
        allow_origins=allowed_origins or ["http://localhost:3000", "http://127.0.0.1:3000"],
        allow_credentials=True,
        allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
        allow_headers=["Authorization", "Content-Type", "X-Requested-With"],
    )

    rate_limit_rpm = int(os.environ.get("RATE_LIMIT_PER_MIN", "600"))
    _rate_buckets: dict[str, deque[float]] = defaultdict(deque)

    @app.middleware("http")
    async def rate_limit_and_headers_middleware(request: Request, call_next) -> Response:
        client_ip = request.client.host if request.client else "unknown"
        now = time.time()
        bucket = _rate_buckets[client_ip]
        while bucket and now - bucket[0] > 60.0:
            bucket.popleft()
        if len(bucket) >= rate_limit_rpm:
            return JSONResponse(
                status_code=429,
                content={"detail": "Rate limit exceeded"},
                headers={"Retry-After": "60", "X-RateLimit-Limit": str(rate_limit_rpm), "X-RateLimit-Remaining": "0"},
            )
        bucket.append(now)

        response = await call_next(request)
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("X-Frame-Options", "DENY")
        response.headers.setdefault("Referrer-Policy", "strict-origin-when-cross-origin")
        response.headers.setdefault("X-RateLimit-Limit", str(rate_limit_rpm))
        response.headers.setdefault("X-RateLimit-Remaining", str(max(0, rate_limit_rpm - len(bucket))))
        return response

    api_v1_prefix = "/api/v1"
    for r in (
        auth.router,
        projects.router,
        scans.router,
        findings.router,
        variants.router,
        rules.router,
        forecast.router,
        models_admin.router,
        integrations.router,
        plugins.router,
    ):
        app.include_router(r, prefix=api_v1_prefix)

    @app.get("/api/v1/health")
    @app.get("/api/health")
    def health() -> dict:
        return {
            "status": "ok",
            "service": "sentinel-nexus-api",
            "version": "2.0.0",
            "app_env": settings.app_env,
        }

    @app.get("/api/v1/ready")
    def readiness() -> dict:
        try:
            _ = db.list_projects()
            return {"status": "ready", "database": "ok"}
        except Exception as exc:
            raise HTTPException(status_code=503, detail=f"Not ready: {exc}")

    @app.get("/metrics", response_class=PlainTextResponse)
    def prometheus_metrics() -> str:
        all_findings = db.list_findings()
        all_scans = db.list_scans()
        by_sev = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
        for f in all_findings:
            if str(f.get("status") or "open") != "resolved":
                sev = str(f.get("severity") or "MEDIUM").upper()
                by_sev[sev] = by_sev.get(sev, 0) + 1
        lines = [
            "# HELP nexus_scans_total Total recorded scans",
            "# TYPE nexus_scans_total counter",
            f"nexus_scans_total {len(all_scans)}",
            "# HELP nexus_findings_open Active open findings by severity",
            "# TYPE nexus_findings_open gauge",
        ]
        for sev, cnt in by_sev.items():
            lines.append(f'nexus_findings_open{{severity="{sev}"}} {cnt}')
        lines.extend(
            [
                "# HELP nexus_events_published Recent in-memory domain events",
                "# TYPE nexus_events_published gauge",
                f"nexus_events_published {len(event_bus.recent_events(limit=500))}",
            ]
        )
        return "\n".join(lines) + "\n"

    legacy_html = ROOT_DIR / "frontend" / "index.html"
    if legacy_html.is_file():
        @app.get("/legacy", include_in_schema=False)
        def serve_legacy_ui() -> FileResponse:
            return FileResponse(str(legacy_html))

    web_out_dir = ROOT_DIR / "apps" / "web" / "out"
    if web_out_dir.is_dir():
        app.mount("/", StaticFiles(directory=str(web_out_dir), html=True), name="nexus-workbench-ui")

    return app


app = create_app()
