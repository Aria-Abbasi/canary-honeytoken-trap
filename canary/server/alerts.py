"""Alert fan-out to webhooks and SMTP.

Beacon responses must never depend on alert delivery. Every channel attempt is
recorded in the alerts table with a pending, sent or failed status, the attempt
count and the last error. Webhook delivery retries with exponential backoff
capped at two seconds; SMTP delivery uses one attempt per call and records any
SMTP error. A failing channel is logged and swallowed, never raised.
"""

from __future__ import annotations

import logging
import smtplib
import time
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from email.message import EmailMessage
from typing import Any, Protocol

import httpx

from ..clock import to_iso, utc_now
from ..config import Settings
from ..db import Database
from ..errors import AlertDeliveryError
from ..repository import AlertStore, EventRow, TokenRow

logger = logging.getLogger(__name__)

MAX_ERROR_CHARS = 500


def backoff_seconds(attempt: int, base_ms: int, cap_ms: int) -> float:
    """Return the sleep before retrying, capped and exponential."""
    safe_attempt = max(1, attempt)
    return min(base_ms * (2 ** (safe_attempt - 1)), cap_ms) / 1000


@dataclass(frozen=True)
class AlertPayload:
    """The operator facing description of a beacon."""

    event_id: int
    token_id: str | None
    token_kind: str | None
    label: str | None
    received_at: str
    peer_ip: str
    region: str
    fingerprint: str
    method: str
    path: str
    user_agent: str | None

    @classmethod
    def from_event(cls, event: EventRow, token: TokenRow | None) -> AlertPayload:
        return cls(
            event_id=int(event.id or 0),
            token_id=event.token_id,
            token_kind=event.token_kind,
            label=token.label if token is not None else None,
            received_at=event.received_at,
            peer_ip=event.peer_ip,
            region=event.region,
            fingerprint=event.fingerprint,
            method=event.method,
            path=event.path,
            user_agent=event.user_agent,
        )

    def as_dict(self) -> dict[str, Any]:
        return {
            "source": "canary-honeytoken-trap",
            "severity": "critical",
            "event_id": self.event_id,
            "token_id": self.token_id,
            "token_kind": self.token_kind,
            "label": self.label,
            "received_at": self.received_at,
            "peer_ip": self.peer_ip,
            "region": self.region,
            "fingerprint": self.fingerprint,
            "method": self.method,
            "path": self.path,
            "user_agent": self.user_agent,
        }

    def subject(self) -> str:
        kind = self.token_kind or "unknown"
        return f"[canary] active honeytoken beacon: {kind} {self.token_id or 'unregistered'}"

    def body(self) -> str:
        return "\n".join(
            [
                "An active honeytoken was triggered.",
                "",
                f"Event id:    {self.event_id}",
                f"Token id:    {self.token_id or 'unregistered'}",
                f"Artifact:    {self.token_kind or 'unknown'}",
                f"Label:       {self.label or 'n/a'}",
                f"Received at: {self.received_at}",
                f"Peer IP:     {self.peer_ip} ({self.region})",
                f"Fingerprint: {self.fingerprint}",
                f"Request:     {self.method} {self.path}",
                f"User agent:  {self.user_agent or 'n/a'}",
                "",
                "Open the incident console for the full capture.",
            ]
        )


@dataclass(frozen=True)
class AlertMessage:
    """A rendered alert ready for any channel."""

    payload: dict[str, Any]
    subject: str
    body: str


class AlertChannel(Protocol):
    """Minimal channel contract used by the dispatcher."""

    name: str

    def send(self, message: AlertMessage) -> None:
        """Deliver one message or raise."""
        ...


class WebhookChannel:
    """POST the alert payload as JSON to an operator webhook."""

    name = "webhook"

    def __init__(self, url: str, timeout_ms: int, transport: httpx.BaseTransport | None = None) -> None:
        self._url = url
        self._timeout = timeout_ms / 1000
        self._transport = transport

    def send(self, message: AlertMessage) -> None:
        with httpx.Client(timeout=self._timeout, transport=self._transport) as client:
            response = client.post(self._url, json=message.payload)
        if response.status_code >= 300:
            raise AlertDeliveryError(f"webhook returned HTTP {response.status_code}")


class SmtpChannel:
    """Send a plain text alert through SMTP."""

    name = "smtp"

    def __init__(
        self,
        host: str,
        port: int,
        sender: str,
        recipients: Sequence[str],
        username: str | None,
        password: str | None,
        starttls: bool,
        timeout_seconds: float,
        factory: Callable[..., Any] | None = None,
    ) -> None:
        self._host = host
        self._port = port
        self._sender = sender
        self._recipients = list(recipients)
        self._username = username
        self._password = password or ""
        self._starttls = starttls
        self._timeout = timeout_seconds
        self._factory = factory or smtplib.SMTP

    def send(self, message: AlertMessage) -> None:
        if not self._recipients:
            raise AlertDeliveryError("SMTP channel has no recipients")
        email = EmailMessage()
        email["Subject"] = message.subject
        email["From"] = self._sender
        email["To"] = ", ".join(self._recipients)
        email.set_content(message.body)
        client = self._factory(self._host, self._port, timeout=self._timeout)
        with client:
            if self._starttls:
                client.starttls()
            if self._username:
                client.login(self._username, self._password)
            client.sendmail(self._sender, self._recipients, email.as_string())


class AlertDispatcher:
    """Deliver one event to every configured channel and record the outcome."""

    def __init__(
        self,
        db: Database,
        settings: Settings,
        *,
        webhook_transport: httpx.BaseTransport | None = None,
        smtp_factory: Callable[..., Any] | None = None,
        sleep: Callable[[float], None] = time.sleep,
        clock: Callable[[], Any] = utc_now,
    ) -> None:
        self._db = db
        self._settings = settings
        self._alerts = AlertStore(db)
        self._webhook_transport = webhook_transport
        self._smtp_factory = smtp_factory
        self._sleep = sleep
        self._clock = clock

    def channels(self) -> list[AlertChannel]:
        """Build the configured channels; the list is empty when disabled."""
        channels: list[AlertChannel] = []
        if self._settings.webhook_url:
            channels.append(
                WebhookChannel(
                    self._settings.webhook_url,
                    self._settings.webhook_timeout_ms,
                    transport=self._webhook_transport,
                )
            )
        if self._settings.smtp_host:
            channels.append(
                SmtpChannel(
                    host=self._settings.smtp_host,
                    port=self._settings.smtp_port,
                    sender=self._settings.smtp_from,
                    recipients=[
                        item.strip() for item in self._settings.smtp_to.split(",") if item.strip()
                    ],
                    username=self._settings.smtp_username,
                    password=self._settings.smtp_password,
                    starttls=self._settings.smtp_starttls,
                    timeout_seconds=self._settings.smtp_timeout_seconds,
                    factory=self._smtp_factory,
                )
            )
        return channels

    def notify(self, event: EventRow, token: TokenRow | None) -> None:
        """Fan out an event; never raises so beacon responses stay unaffected."""
        try:
            alert = AlertPayload.from_event(event, token)
            message = AlertMessage(
                payload=alert.as_dict(),
                subject=alert.subject(),
                body=alert.body(),
            )
            for channel in self.channels():
                self._dispatch_channel(channel, message)
        except Exception:
            logger.exception(
                "alert_fanout_failed",
                extra={"context": {"event_id": event.id}},
            )

    def _dispatch_channel(self, channel: AlertChannel, message: AlertMessage) -> None:
        event_id = int(message.payload.get("event_id") or 0)
        try:
            alert_id = self._alerts.create(
                event_id=event_id,
                channel=channel.name,
                now=to_iso(self._clock()),
            )
        except Exception:
            logger.exception(
                "alert_record_failed",
                extra={"context": {"event_id": event_id, "channel": channel.name}},
            )
            return
        max_attempts = self._settings.alert_max_attempts
        attempts = 0
        last_error = ""
        for attempt in range(1, max_attempts + 1):
            attempts = attempt
            try:
                channel.send(message)
            except Exception as exc:
                last_error = f"{type(exc).__name__}: {exc}"[:MAX_ERROR_CHARS]
                logger.warning(
                    "alert_delivery_failed",
                    extra={
                        "context": {
                            "event_id": event_id,
                            "channel": channel.name,
                            "attempt": attempt,
                            "error": last_error,
                        }
                    },
                )
                if attempt < max_attempts:
                    self._sleep(
                        backoff_seconds(
                            attempt,
                            self._settings.alert_backoff_base_ms,
                            self._settings.alert_backoff_cap_ms,
                        )
                    )
                continue
            self._alerts.mark_sent(alert_id, attempts, to_iso(self._clock()))
            logger.info(
                "alert_delivered",
                extra={
                    "context": {
                        "event_id": event_id,
                        "channel": channel.name,
                        "attempts": attempts,
                    }
                },
            )
            return
        self._alerts.mark_failed(alert_id, attempts, last_error, to_iso(self._clock()))
