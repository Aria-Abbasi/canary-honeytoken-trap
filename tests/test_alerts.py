"""Alert channels, backoff and dispatcher accounting."""

from __future__ import annotations

import smtplib
from pathlib import Path

import httpx
import pytest

from canary.errors import AlertDeliveryError
from canary.runtime import CanaryRuntime
from canary.server.alerts import (
    AlertMessage,
    AlertPayload,
    SmtpChannel,
    WebhookChannel,
    backoff_seconds,
)
from conftest import build_settings


def make_smtp_factory(failing: bool = False):
    class FakeSMTP:
        instances: list[FakeSMTP] = []

        def __init__(self, host: str, port: int, timeout: float | None = None) -> None:
            self.host = host
            self.port = port
            self.timeout = timeout
            self.started_tls = False
            self.logged_in: tuple[str, str] | None = None
            self.sent: list[tuple[str, list[str], str]] = []
            FakeSMTP.instances.append(self)

        def __enter__(self) -> FakeSMTP:
            return self

        def __exit__(self, *exc_info: object) -> bool:
            return False

        def starttls(self) -> None:
            self.started_tls = True

        def login(self, username: str, password: str) -> None:
            self.logged_in = (username, password)

        def sendmail(self, sender: str, recipients: list[str], message: str) -> None:
            if failing:
                raise smtplib.SMTPException("relay refused")
            self.sent.append((sender, list(recipients), message))

    return FakeSMTP


def test_backoff_is_exponential_and_capped() -> None:
    assert backoff_seconds(0, 250, 2000) == 0.25
    assert backoff_seconds(1, 250, 2000) == 0.25
    assert backoff_seconds(2, 250, 2000) == 0.5
    assert backoff_seconds(3, 250, 2000) == 1.0
    assert backoff_seconds(4, 250, 2000) == 2.0
    assert backoff_seconds(9, 250, 2000) == 2.0


def test_alert_payload_renders_subject_and_body() -> None:
    payload = AlertPayload(
        event_id=7,
        token_id="5167e154",
        token_kind="pdf",
        label="vendor statement",
        received_at="2021-09-14T08:00:00Z",
        peer_ip="8.8.8.8",
        region="AMER",
        fingerprint="aa25f7f1c256c158",
        method="GET",
        path="/b/cnry_5167e154_x.gif",
        user_agent="probe/1.0",
    )
    assert payload.subject() == "[canary] active honeytoken beacon: pdf 5167e154"
    body = payload.body()
    assert "Event id:    7" in body
    assert "Peer IP:     8.8.8.8 (AMER)" in body
    assert payload.as_dict()["severity"] == "critical"


def test_webhook_channel_raises_on_error_status() -> None:
    transport = httpx.MockTransport(lambda request: httpx.Response(503))
    channel = WebhookChannel("https://hooks.example.test/canary", 500, transport=transport)
    message = AlertMessage(payload={"event_id": 1}, subject="subject", body="body")
    with pytest.raises(AlertDeliveryError) as excinfo:
        channel.send(message)
    assert "503" in str(excinfo.value)


def test_webhook_channel_accepts_success() -> None:
    transport = httpx.MockTransport(lambda request: httpx.Response(204))
    channel = WebhookChannel("https://hooks.example.test/canary", 500, transport=transport)
    channel.send(AlertMessage(payload={"event_id": 1}, subject="subject", body="body"))


def test_smtp_channel_requires_recipients() -> None:
    channel = SmtpChannel(
        host="mail.example.test",
        port=2525,
        sender="canary@example.test",
        recipients=[],
        username=None,
        password=None,
        starttls=False,
        timeout_seconds=2.0,
    )
    with pytest.raises(AlertDeliveryError):
        channel.send(AlertMessage(payload={}, subject="s", body="b"))


def test_smtp_delivery_is_recorded(tmp_path: Path, client_factory) -> None:
    factory = make_smtp_factory()
    settings = build_settings(
        tmp_path,
        SMTP_HOST="mail.example.test",
        SMTP_PORT="2525",
        SMTP_TO="soc@example.test",
        SMTP_FROM="canary@example.test",
        SMTP_STARTTLS="false",
    )
    with client_factory(settings, smtp_factory=factory) as client:
        runtime = client.app.state.canary
        minted = runtime.tokens.mint(kind="pdf", label="smtp target")
        response = client.get(f"/b/{minted.value}.gif")
        alerts = runtime.alerts.list()
    assert response.status_code == 200
    assert len(alerts) == 1
    assert alerts[0].channel == "smtp"
    assert alerts[0].status == "sent"
    instance = factory.instances[0]
    assert instance.host == "mail.example.test"
    assert instance.port == 2525
    assert instance.sent
    sender, recipients, message = instance.sent[0]
    assert sender == "canary@example.test"
    assert recipients == ["soc@example.test"]
    assert minted.token_id in message
    assert "honeytoken" in message


def test_smtp_failure_is_recorded_without_breaking_the_pixel(tmp_path: Path, client_factory) -> None:
    factory = make_smtp_factory(failing=True)
    settings = build_settings(
        tmp_path,
        SMTP_HOST="mail.example.test",
        SMTP_TO="soc@example.test",
        SMTP_FROM="canary@example.test",
        SMTP_STARTTLS="false",
        CANARY_ALERT_MAX_ATTEMPTS="2",
        CANARY_ALERT_BACKOFF_BASE_MS="1",
        CANARY_ALERT_BACKOFF_CAP_MS="1",
    )
    with client_factory(settings, smtp_factory=factory) as client:
        runtime = client.app.state.canary
        minted = runtime.tokens.mint(kind="credentials", label="smtp failure")
        response = client.get(f"/b/{minted.value}.gif")
        alerts = runtime.alerts.list()
    assert response.status_code == 200
    assert alerts[0].status == "failed"
    assert alerts[0].attempts == 2
    assert "SMTPException" in (alerts[0].last_error or "")


def test_channel_selection_follows_configuration(tmp_path: Path) -> None:
    plain = CanaryRuntime.build(build_settings(tmp_path / "plain"))
    assert plain.dispatcher.channels() == []
    configured = CanaryRuntime.build(
        build_settings(
            tmp_path / "configured",
            CANARY_WEBHOOK_URL="https://hooks.example.test/canary",
            SMTP_HOST="mail.example.test",
            SMTP_TO="soc@example.test",
        )
    )
    names = [channel.name for channel in configured.dispatcher.channels()]
    assert names == ["webhook", "smtp"]
