"""Beacon listener: pixels, acknowledgements, suppression and alert fan-out."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import httpx
import pytest
from fastapi.testclient import TestClient

from canary.generators.tokens import format_token
from canary.server.fingerprint import fingerprint_hash
from canary.server.pixel import pixel_gif, pixel_png
from conftest import build_settings

UNKNOWN_TOKEN = format_token("deadbeef", b"\x00" * 16)


def make_webhook(failures: int = 0, status: int = 202) -> tuple[httpx.MockTransport, dict[str, Any]]:
    calls: dict[str, Any] = {"count": 0, "payloads": []}

    def handler(request: httpx.Request) -> httpx.Response:
        calls["count"] += 1
        calls["payloads"].append(json.loads(request.content.decode("utf-8")))
        if calls["count"] <= failures:
            return httpx.Response(500, json={"error": "temporary"})
        return httpx.Response(status, json={"ok": True})

    return httpx.MockTransport(handler), calls


def test_gif_hit_returns_pixel_and_records_an_event(client: TestClient, minted) -> None:
    runtime = client.app.state.canary
    response = client.get(
        f"/b/{minted.value}.gif",
        headers={"user-agent": "probe/1.0", "accept-language": "en-GB"},
    )
    assert response.status_code == 200
    assert response.headers["content-type"] == "image/gif"
    assert response.headers["cache-control"].startswith("no-store")
    assert response.content == pixel_gif()
    events = runtime.events.list()
    assert len(events) == 1
    event = events[0]
    assert event.status == "active"
    assert event.token_id == minted.token_id
    assert event.token_kind == "env"
    assert event.peer_ip == "127.0.0.1"
    assert event.region == "LOOPBACK"
    assert event.method == "GET"
    assert event.path == f"/b/{minted.value}.gif"
    assert event.user_agent == "probe/1.0"
    assert event.accept_language == "en-GB"
    assert event.fingerprint == fingerprint_hash(
        event.user_agent,
        event.accept,
        event.accept_encoding,
        event.accept_language,
        runtime.settings.fingerprint_salt,
    )


def test_png_hit_returns_a_png_and_records_an_event(client: TestClient, minted) -> None:
    response = client.get(f"/b/{minted.value}.png")
    assert response.status_code == 200
    assert response.headers["content-type"] == "image/png"
    assert response.content == pixel_png()
    event = client.app.state.canary.events.list()[0]
    assert event.status == "active"
    assert event.token_kind == "env"


def test_acknowledgement_endpoint_accepts_get_and_post(client: TestClient, minted) -> None:
    first = client.get(f"/t/{minted.value}", headers={"user-agent": "probe/1.0"})
    second = client.post(f"/t/{minted.value}", json={"credential": minted.value})
    assert first.status_code == 200
    assert second.status_code == 200
    payload = first.json()
    assert payload["status"] == "queued"
    assert payload["ticket"].startswith("req_")
    assert payload["service"] == "secrets-rotation-api"
    assert "received_at" in payload
    assert set(payload) == set(second.json())
    events = client.app.state.canary.events.list()
    assert len(events) == 2
    assert all(event.status == "active" for event in events)
    assert {event.method for event in events} == {"GET", "POST"}


def test_unknown_token_gets_the_pixel_but_is_suppressed(client: TestClient) -> None:
    response = client.get(f"/b/{UNKNOWN_TOKEN}.gif")
    assert response.status_code == 200
    assert response.content == pixel_gif()
    event = client.app.state.canary.events.list()[0]
    assert event.status == "suppressed"
    assert event.suppress_reason == "unknown-token"
    assert event.token_id == "deadbeef"
    assert client.app.state.canary.alerts.list() == []


def test_malformed_token_is_recorded_without_an_identifier(client: TestClient) -> None:
    response = client.get("/b/not-a-real-token.gif")
    assert response.status_code == 200
    event = client.app.state.canary.events.list()[0]
    assert event.status == "suppressed"
    assert event.suppress_reason == "malformed-token"
    assert event.token_id is None


def test_revoked_token_is_suppressed(client: TestClient) -> None:
    runtime = client.app.state.canary
    minted = runtime.tokens.mint(kind="docx", label="revoked decoy")
    runtime.tokens.revoke(minted.token_id)
    response = client.get(f"/b/{minted.value}.gif")
    assert response.status_code == 200
    event = runtime.events.list()[0]
    assert event.status == "suppressed"
    assert event.suppress_reason == "revoked-token"
    assert event.token_id == minted.token_id
    assert event.token_kind == "docx"
    assert runtime.alerts.list() == []


def test_forwarded_for_is_ignored_from_an_untrusted_peer(
    tmp_path: Path,
    client_factory,
) -> None:
    settings = build_settings(tmp_path)
    with client_factory(settings, client_ip="203.0.113.9") as client:
        minted = client.app.state.canary.tokens.mint(kind="env", label="xff")
        client.get(f"/b/{minted.value}.gif", headers={"x-forwarded-for": "8.8.8.8"})
        event = client.app.state.canary.events.list()[0]
    assert event.peer_ip == "203.0.113.9"
    assert event.region == "DOCUMENTATION"
    assert event.forwarded_for is None


def test_forwarded_headers_are_honoured_from_a_trusted_proxy(client: TestClient, minted) -> None:
    response = client.get(
        f"/b/{minted.value}.gif",
        headers={
            "x-forwarded-for": "8.8.8.8, 127.0.0.1",
            "x-forwarded-proto": "https",
            "x-forwarded-sni": "invoices.example.test",
            "x-forwarded-tls-version": "TLSv1.3",
        },
    )
    assert response.status_code == 200
    event = client.app.state.canary.events.list()[0]
    assert event.peer_ip == "8.8.8.8"
    assert event.region == "AMER"
    assert event.forwarded_for == "8.8.8.8, 127.0.0.1"
    assert event.scheme == "https"
    assert event.tls_version == "TLSv1.3"
    assert event.tls_sni == "invoices.example.test"


def test_sensitive_headers_are_redacted(client: TestClient, minted) -> None:
    client.get(
        f"/b/{minted.value}.gif",
        headers={
            "user-agent": "Mozilla/5.0 (X11; Linux x86_64)",
            "authorization": "Bearer hunter2",
            "cookie": "session=abc123",
            "x-api-key": "plain-key",
            "x-canary-token": minted.value,
        },
    )
    event = client.app.state.canary.events.list()[0]
    stored = json.loads(event.headers_json)
    assert stored["authorization"] == "[redacted]"
    assert stored["cookie"] == "[redacted]"
    assert stored["x-api-key"] == "[redacted]"
    assert stored["x-canary-token"] == "[redacted]"
    assert stored["user-agent"] == "Mozilla/5.0 (X11; Linux x86_64)"
    assert minted.value not in event.headers_json
    assert "hunter2" not in event.headers_json


def test_fingerprints_are_stable_per_client_stack(client: TestClient, minted) -> None:
    first = client.get(f"/b/{minted.value}.gif", headers={"user-agent": "probe/1.0"})
    second = client.get(f"/b/{minted.value}.gif", headers={"user-agent": "probe/1.0"})
    third = client.get(f"/b/{minted.value}.gif", headers={"user-agent": "probe/2.0"})
    assert first.status_code == second.status_code == third.status_code == 200
    events = client.app.state.canary.events.list()
    assert events[0].fingerprint != events[1].fingerprint
    assert events[1].fingerprint == events[2].fingerprint


def test_reverse_dns_uses_the_injected_resolver(tmp_path: Path, client_factory) -> None:
    settings = build_settings(tmp_path, CANARY_REVERSE_DNS="true")

    def resolver(ip: str) -> tuple[str, list[str], list[str]]:
        return ("probe.example.test", [], [ip])

    with client_factory(settings, resolver=resolver) as client:
        minted = client.app.state.canary.tokens.mint(kind="env", label="dns")
        client.get(f"/b/{minted.value}.gif")
        event = client.app.state.canary.events.list()[0]
    assert event.reverse_dns == "probe.example.test"


def test_reverse_dns_failure_is_safe(tmp_path: Path, client_factory) -> None:
    settings = build_settings(tmp_path, CANARY_REVERSE_DNS="true")

    def resolver(ip: str) -> tuple[str, list[str], list[str]]:
        raise OSError("no PTR record")

    with client_factory(settings, resolver=resolver) as client:
        minted = client.app.state.canary.tokens.mint(kind="env", label="dns failure")
        response = client.get(f"/b/{minted.value}.gif")
        event = client.app.state.canary.events.list()[0]
    assert response.status_code == 200
    assert event.reverse_dns is None


def test_webhook_alert_is_sent_and_recorded(tmp_path: Path, client_factory) -> None:
    transport, calls = make_webhook()
    settings = build_settings(
        tmp_path,
        CANARY_WEBHOOK_URL="https://hooks.example.test/canary",
    )
    with client_factory(settings, webhook_transport=transport) as client:
        runtime = client.app.state.canary
        minted = runtime.tokens.mint(kind="pdf", label="webhook target")
        response = client.get(f"/b/{minted.value}.png", headers={"user-agent": "probe/1.0"})
        alerts = runtime.alerts.list()
    assert response.status_code == 200
    assert len(alerts) == 1
    assert alerts[0].channel == "webhook"
    assert alerts[0].status == "sent"
    assert alerts[0].attempts == 1
    assert calls["count"] == 1
    payload = calls["payloads"][0]
    assert payload["token_id"] == minted.token_id
    assert payload["token_kind"] == "pdf"
    assert payload["fingerprint"]
    assert payload["severity"] == "critical"


def test_webhook_retries_then_succeeds(tmp_path: Path, client_factory) -> None:
    transport, calls = make_webhook(failures=1)
    settings = build_settings(
        tmp_path,
        CANARY_WEBHOOK_URL="https://hooks.example.test/canary",
    )
    with client_factory(settings, webhook_transport=transport) as client:
        runtime = client.app.state.canary
        minted = runtime.tokens.mint(kind="sqlite", label="retry")
        client.get(f"/b/{minted.value}.gif")
        alerts = runtime.alerts.list()
    assert calls["count"] == 2
    assert alerts[0].status == "sent"
    assert alerts[0].attempts == 2


def test_webhook_failure_is_recorded_and_pixel_still_returns(
    tmp_path: Path,
    client_factory,
) -> None:
    transport, calls = make_webhook(failures=10)
    settings = build_settings(
        tmp_path,
        CANARY_WEBHOOK_URL="https://hooks.example.test/canary",
    )
    with client_factory(settings, webhook_transport=transport) as client:
        runtime = client.app.state.canary
        minted = runtime.tokens.mint(kind="credentials", label="failure")
        response = client.get(f"/b/{minted.value}.gif")
        alerts = runtime.alerts.list()
        events = runtime.events.list()
    assert response.status_code == 200
    assert response.content == pixel_gif()
    assert calls["count"] == 3
    assert alerts[0].status == "failed"
    assert alerts[0].attempts == 3
    assert alerts[0].last_error
    assert "500" in (alerts[0].last_error or "")
    assert events[0].status == "active"


def test_suppressed_hits_do_not_alert(tmp_path: Path, client_factory) -> None:
    transport, calls = make_webhook()
    settings = build_settings(
        tmp_path,
        CANARY_WEBHOOK_URL="https://hooks.example.test/canary",
    )
    with client_factory(settings, webhook_transport=transport) as client:
        runtime = client.app.state.canary
        minted = runtime.tokens.mint(kind="env", label="suppressed")
        runtime.tokens.revoke(minted.token_id)
        response = client.get(f"/b/{minted.value}.gif")
        alerts = runtime.alerts.list()
    assert response.status_code == 200
    assert alerts == []
    assert calls["count"] == 0


def test_pixel_survives_a_persistence_failure(client: TestClient, monkeypatch: pytest.MonkeyPatch) -> None:
    runtime = client.app.state.canary
    minted = runtime.tokens.mint(kind="env", label="persistence failure")

    def boom(event: Any) -> int:
        raise RuntimeError("database is offline")

    monkeypatch.setattr(runtime.events, "record", boom)
    response = client.get(f"/b/{minted.value}.gif")
    assert response.status_code == 200
    assert response.content == pixel_gif()


def test_healthz_and_root_metadata(client: TestClient) -> None:
    health = client.get("/healthz")
    assert health.status_code == 200
    payload = health.json()
    assert payload["status"] == "ok"
    assert payload["database"] == "sqlite"
    assert payload["version"] == "1.0.0"
    root = client.get("/")
    assert root.status_code == 200
    assert root.json()["service"] == "canary-honeytoken-trap"
    assert root.json()["health"] == "/healthz"
