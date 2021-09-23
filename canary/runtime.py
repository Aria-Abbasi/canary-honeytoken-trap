"""Composition root shared by the ASGI application and the CLI."""

from __future__ import annotations

import logging
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any

from .clock import utc_now
from .config import Settings
from .db import Database
from .generators.tokens import TokenService
from .keys import KeyRing
from .logging_setup import configure_logging
from .rate_limit import RateTracker
from .repository import AlertStore, EventStore, TarpitStore, TokenStore
from .server.alerts import AlertDispatcher

logger = logging.getLogger(__name__)


@dataclass
class CanaryRuntime:
    """Everything the HTTP surfaces and CLI need, wired once."""

    settings: Settings
    db: Database
    keyring: KeyRing
    tokens: TokenService
    token_store: TokenStore
    events: EventStore
    alerts: AlertStore
    tarpit: TarpitStore
    dispatcher: AlertDispatcher
    tracker: RateTracker
    clock: Callable[[], datetime] = field(default=utc_now)
    resolver: Callable[[str], tuple[str, list[str], list[str]]] | None = None

    @classmethod
    def build(
        cls,
        settings: Settings | None = None,
        *,
        webhook_transport: Any = None,
        smtp_factory: Any = None,
        alert_sleep: Callable[[float], None] = time.sleep,
        resolver: Callable[[str], tuple[str, list[str], list[str]]] | None = None,
        clock: Callable[[], datetime] = utc_now,
    ) -> CanaryRuntime:
        """Initialise persistence and every service exactly once."""
        active_settings = settings or Settings.from_env()
        configure_logging(active_settings.log_level)
        db = Database(active_settings.database_url)
        db.initialize()
        keyring = KeyRing(db, active_settings.key_secret)
        dispatcher = AlertDispatcher(
            db,
            active_settings,
            webhook_transport=webhook_transport,
            smtp_factory=smtp_factory,
            sleep=alert_sleep,
            clock=clock,
        )
        runtime = cls(
            settings=active_settings,
            db=db,
            keyring=keyring,
            tokens=TokenService(db, active_settings, keyring, clock=clock),
            token_store=TokenStore(db),
            events=EventStore(db),
            alerts=AlertStore(db),
            tarpit=TarpitStore(db),
            dispatcher=dispatcher,
            tracker=RateTracker(
                active_settings.tarpit_window_seconds,
                active_settings.tarpit_max_ips,
            ),
            clock=clock,
            resolver=resolver,
        )
        logger.info(
            "runtime_ready",
            extra={"context": active_settings.redacted_summary()},
        )
        return runtime
