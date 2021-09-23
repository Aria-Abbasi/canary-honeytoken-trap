"""Beacon listener: pixel endpoints, acknowledgement endpoint and health.

Unknown, malformed, expired and revoked tokens all receive the same pixel or
JSON acknowledgement so an attacker cannot distinguish a live decoy from a dead
one. Suppressed hits are recorded with a reason but never raise an alert.
"""

from __future__ import annotations

import json
import logging
import secrets
from dataclasses import dataclass, replace
from datetime import datetime
from typing import Any

from fastapi import APIRouter, BackgroundTasks, Request
from fastapi.responses import JSONResponse, Response

from .. import __version__
from ..clock import to_iso
from ..errors import TokenError
from ..repository import EventRow
from ..runtime import CanaryRuntime
from .fingerprint import (
    fingerprint_hash,
    is_trusted_address,
    parse_trusted_networks,
    redact_headers,
    resolve_client_ip,
    reverse_dns,
)
from .geo import region_for_ip
from .pixel import pixel_gif, pixel_png

logger = logging.getLogger(__name__)

PIXEL_HEADERS = {
    "Cache-Control": "no-store, no-cache, must-revalidate, private",
    "Pragma": "no-cache",
    "X-Content-Type-Options": "nosniff",
}
JSON_HEADERS = {"Cache-Control": "no-store"}
MAX_FIELD_CHARS = 512
SUPPRESSION_REASONS = {
    "malformed": "malformed-token",
    "unknown": "unknown-token",
    "signature": "invalid-signature",
    "key-unavailable": "key-unavailable",
    "revoked": "revoked-token",
    "expired": "expired-token",
}


@dataclass(frozen=True)
class BeaconCapture:
    """Normalised metadata extracted from one beacon request."""

    peer_ip: str
    forwarded_for: str | None
    reverse_dns: str | None
    method: str
    path: str
    query_string: str | None
    user_agent: str | None
    accept: str | None
    accept_language: str | None
    accept_encoding: str | None
    referer: str | None
    region: str
    fingerprint: str
    headers_json: str
    scheme: str | None
    tls_version: str | None
    tls_sni: str | None


def _header(request: Request, name: str, limit: int = MAX_FIELD_CHARS) -> str | None:
    value = request.headers.get(name)
    if value is None:
        return None
    return value.strip()[:limit] or None


def _first_forwarded_value(value: str | None) -> str | None:
    if not value:
        return None
    first = value.split(",")[0].strip()
    return first or None


def capture_request(
    request: Request,
    *,
    settings: Any,
    resolver: Any = None,
) -> BeaconCapture:
    """Extract and normalise capture metadata from a request."""
    trusted_networks = parse_trusted_networks(settings.trusted_proxies)
    peer_ip = request.client.host if request.client else "unknown"
    peer_trusted = is_trusted_address(peer_ip, trusted_networks)
    forwarded_for = _header(request, "x-forwarded-for", 1024) if peer_trusted else None
    client_ip = resolve_client_ip(peer_ip, forwarded_for, trusted_networks)

    scheme = request.url.scheme
    tls_version: str | None = None
    tls_sni: str | None = None
    if peer_trusted:
        forwarded_proto = _first_forwarded_value(_header(request, "x-forwarded-proto"))
        if forwarded_proto in {"http", "https"}:
            scheme = forwarded_proto
        tls_version = _header(request, "x-forwarded-tls-version", 64)
        tls_sni = _header(request, "x-forwarded-sni", 255)

    user_agent = _header(request, "user-agent")
    accept = _header(request, "accept")
    accept_encoding = _header(request, "accept-encoding")
    accept_language = _header(request, "accept-language")

    resolved = None
    if settings.reverse_dns_enabled:
        resolved = reverse_dns(client_ip, settings.dns_timeout_ms, resolver)

    return BeaconCapture(
        peer_ip=client_ip,
        forwarded_for=forwarded_for,
        reverse_dns=resolved,
        method=request.method,
        path=request.url.path[:MAX_FIELD_CHARS],
        query_string=(request.url.query or None)[:MAX_FIELD_CHARS] if request.url.query else None,
        user_agent=user_agent,
        accept=accept,
        accept_language=accept_language,
        accept_encoding=accept_encoding,
        referer=_header(request, "referer"),
        region=region_for_ip(client_ip),
        fingerprint=fingerprint_hash(
            user_agent,
            accept,
            accept_encoding,
            accept_language,
            settings.fingerprint_salt,
        ),
        headers_json=json.dumps(redact_headers(request.headers.items()), separators=(",", ":")),
        scheme=scheme,
        tls_version=tls_version,
        tls_sni=tls_sni,
    )


def _acknowledgement(now: datetime) -> dict[str, Any]:
    return {
        "status": "queued",
        "ticket": f"req_{secrets.token_hex(8)}",
        "received_at": to_iso(now),
        "service": "secrets-rotation-api",
        "message": "Credential reference accepted for review.",
    }


def create_beacon_router(runtime: CanaryRuntime) -> APIRouter:
    """Build the beacon router bound to a runtime."""
    settings = runtime.settings
    router = APIRouter(tags=["beacon"])
    pixels = {"gif": pixel_gif(), "png": pixel_png()}

    def record(
        request: Request,
        token: str,
        channel: str,
        background: BackgroundTasks,
    ) -> None:
        try:
            capture = capture_request(request, settings=settings, resolver=runtime.resolver)
        except Exception:
            logger.exception("beacon_capture_failed", extra={"context": {"channel": channel}})
            return

        status = "active"
        reason: str | None = None
        token_record = None
        token_id: str | None = None
        token_kind: str | None = None
        try:
            token_record = runtime.tokens.verify(token, now=runtime.clock())
            token_id = token_record.id
            token_kind = token_record.kind
        except TokenError as exc:
            status = "suppressed"
            reason = SUPPRESSION_REASONS.get(exc.reason, "verification-error")
            token_id = exc.token_id
            if token_id:
                stored = runtime.tokens.lookup(token_id)
                if stored is not None:
                    token_kind = stored.kind
        except Exception:
            status = "suppressed"
            reason = "verification-error"
            logger.exception("beacon_verification_failed", extra={"context": {"channel": channel}})

        event = EventRow(
            id=None,
            token_id=token_id,
            token_kind=token_kind,
            received_at=to_iso(runtime.clock()),
            peer_ip=capture.peer_ip,
            forwarded_for=capture.forwarded_for,
            reverse_dns=capture.reverse_dns,
            method=capture.method,
            path=capture.path,
            query_string=capture.query_string,
            user_agent=capture.user_agent,
            accept=capture.accept,
            accept_language=capture.accept_language,
            accept_encoding=capture.accept_encoding,
            referer=capture.referer,
            region=capture.region,
            fingerprint=capture.fingerprint,
            headers_json=capture.headers_json,
            scheme=capture.scheme,
            tls_version=capture.tls_version,
            tls_sni=capture.tls_sni,
            status=status,
            suppress_reason=reason,
        )
        try:
            event_id = runtime.events.record(event)
        except Exception:
            logger.exception(
                "beacon_event_persistence_failed",
                extra={"context": {"channel": channel, "token_id": token_id}},
            )
            return
        logger.info(
            "beacon_received",
            extra={
                "context": {
                    "event_id": event_id,
                    "token_id": token_id,
                    "channel": channel,
                    "status": status,
                    "reason": reason,
                    "peer_ip": capture.peer_ip,
                    "fingerprint": capture.fingerprint,
                }
            },
        )
        if status == "active" and token_record is not None:
            background.add_task(runtime.dispatcher.notify, replace(event, id=event_id), token_record)

    @router.get("/b/{token}.gif", response_class=Response)
    def beacon_gif(token: str, request: Request, background: BackgroundTasks) -> Response:
        record(request, token, "gif", background)
        return Response(content=pixels["gif"], media_type="image/gif", headers=PIXEL_HEADERS)

    @router.get("/b/{token}.png", response_class=Response)
    def beacon_png(token: str, request: Request, background: BackgroundTasks) -> Response:
        record(request, token, "png", background)
        return Response(content=pixels["png"], media_type="image/png", headers=PIXEL_HEADERS)

    @router.get("/t/{token}")
    @router.post("/t/{token}")
    def token_endpoint(token: str, request: Request, background: BackgroundTasks) -> JSONResponse:
        record(request, token, "token", background)
        return JSONResponse(_acknowledgement(runtime.clock()), headers=JSON_HEADERS)

    @router.get("/healthz", tags=["meta"])
    def healthz() -> JSONResponse:
        healthy = runtime.db.ping()
        payload = {
            "status": "ok" if healthy else "degraded",
            "version": __version__,
            "database": runtime.db.backend,
            "time": to_iso(runtime.clock()),
        }
        return JSONResponse(payload, status_code=200 if healthy else 503, headers=JSON_HEADERS)

    return router
