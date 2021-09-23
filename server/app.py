"""ASGI entrypoint.

Run it with the factory flag::

    uvicorn server.app:create_app --factory --host 0.0.0.0 --port 8080

The factory keeps import time free of database side effects, which is what tests
and the CLI rely on.
"""

from __future__ import annotations

import asyncio
import logging
import time
from collections.abc import Awaitable, Callable
from datetime import datetime
from typing import Any

from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse

from canary import __version__
from canary.clock import utc_now
from canary.config import Settings
from canary.errors import CanaryError
from canary.runtime import CanaryRuntime
from canary.server.beacon import create_beacon_router
from canary.server.dashboard import create_dashboard_router
from canary.server.tarpit import create_tarpit_router

logger = logging.getLogger(__name__)

SERVICE_NAME = "canary-honeytoken-trap"


def create_app(
    settings: Settings | None = None,
    *,
    runtime: CanaryRuntime | None = None,
    resolver: Callable[[str], tuple[str, list[str], list[str]]] | None = None,
    webhook_transport: Any = None,
    smtp_factory: Any = None,
    alert_sleep: Callable[[float], None] = time.sleep,
    tarpit_sleep: Callable[[float], Awaitable[None]] = asyncio.sleep,
    monotonic: Callable[[], float] = time.monotonic,
    clock: Callable[[], datetime] = utc_now,
) -> FastAPI:
    """Build the ASGI application and wire every router to one runtime."""
    active_runtime = runtime or CanaryRuntime.build(
        settings,
        webhook_transport=webhook_transport,
        smtp_factory=smtp_factory,
        alert_sleep=alert_sleep,
        resolver=resolver,
        clock=clock,
    )
    app = FastAPI(
        title="Canary Honeytoken Trap",
        version=__version__,
        summary="Signed honeytokens, beacon capture, alert fan-out and a tarpit control plane.",
        description=(
            "Self-hosted deception platform. Plant signed decoy artifacts, record "
            "beacons in SQLite or PostgreSQL, fan alerts out to webhooks and SMTP, "
            "and slow automated probing with a deterministic tarpit."
        ),
    )
    app.state.canary = active_runtime
    app.add_middleware(
        CORSMiddleware,
        allow_origins=list(active_runtime.settings.cors_origins),
        allow_credentials=False,
        allow_methods=["GET", "POST"],
        allow_headers=["Authorization", "Content-Type"],
    )
    app.include_router(create_beacon_router(active_runtime))
    app.include_router(
        create_tarpit_router(active_runtime, sleep=tarpit_sleep, monotonic=monotonic)
    )
    app.include_router(create_dashboard_router(active_runtime))

    @app.get("/", tags=["meta"])
    def root() -> dict[str, Any]:
        return {
            "service": SERVICE_NAME,
            "version": __version__,
            "docs": "/docs",
            "health": "/healthz",
            "beacon": "/b/{token}.gif",
            "acknowledge": "/t/{token}",
            "dashboard": "/api/stats",
            "tarpit": [
                "/api/v1/s3/buckets",
                "/api/v1/iam/users",
                "/api/v1/secrets",
                "/api/v1/ec2/instances",
            ],
        }

    @app.exception_handler(CanaryError)
    async def canary_error_handler(request: Request, exc: CanaryError) -> JSONResponse:
        logger.warning(
            "request_failed",
            extra={"context": {"path": request.url.path, "error": type(exc).__name__}},
        )
        return JSONResponse(
            status_code=400,
            content={"error": type(exc).__name__, "message": str(exc)},
        )

    return app
