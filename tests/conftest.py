"""Shared fixtures: isolated databases, runtimes and HTTP clients."""

from __future__ import annotations

import asyncio
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient

from canary.config import Settings
from canary.runtime import CanaryRuntime

BASE_ENV = {
    "CANARY_PUBLIC_BASE_URL": "http://canary.example.test",
    "CANARY_REVERSE_DNS": "false",
    "CANARY_LOG_LEVEL": "WARNING",
    "CANARY_FINGERPRINT_SALT": "test-salt",
    "CANARY_TARPIT_BASE_MS": "1",
    "CANARY_TARPIT_GROWTH": "1.5",
    "CANARY_TARPIT_CAP_MS": "5",
    "CANARY_ALERT_BACKOFF_BASE_MS": "1",
    "CANARY_ALERT_BACKOFF_CAP_MS": "1",
    "CANARY_WEBHOOK_TIMEOUT_MS": "500",
}


def build_settings(tmp_path: Path, **overrides: Any) -> Settings:
    """Build settings for a test with an isolated SQLite file."""
    env = dict(BASE_ENV)
    env["CANARY_DATABASE_URL"] = f"sqlite:///{tmp_path / 'canary.db'}"
    env.update({key: str(value) for key, value in overrides.items()})
    return Settings.from_env(env)


@pytest.fixture()
def settings(tmp_path: Path) -> Settings:
    return build_settings(tmp_path)


@pytest.fixture()
def runtime(settings: Settings) -> CanaryRuntime:
    return CanaryRuntime.build(settings)


async def noop_sleep(seconds: float) -> None:
    """Async no-op used to keep tarpit tests instant."""
    await asyncio.sleep(0)


@pytest.fixture()
def client_factory() -> Callable[..., TestClient]:
    def factory(
        settings: Settings,
        *,
        client_ip: str = "127.0.0.1",
        **app_kwargs: Any,
    ) -> TestClient:
        from server.app import create_app

        app_kwargs.setdefault("tarpit_sleep", noop_sleep)
        app = create_app(settings, **app_kwargs)
        return TestClient(app, client=(client_ip, 50000))

    return factory


@pytest.fixture()
def client(client_factory: Callable[..., TestClient], settings: Settings) -> TestClient:
    with client_factory(settings) as instance:
        yield instance


@pytest.fixture()
def minted(client: TestClient):
    return client.app.state.canary.tokens.mint(kind="env", label="fixture env decoy")
