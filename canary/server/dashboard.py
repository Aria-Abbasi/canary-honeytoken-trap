"""JSON API consumed by the incident console.

The router exposes token inventory and minting, revocation, event history and the
aggregated statistics used by the React console. Every payload is built from the
database; nothing is cached between requests. Authentication is optional: when
CANARY_ADMIN_TOKEN is set, every /api route requires a bearer token compared with
hmac.compare_digest.
"""

from __future__ import annotations

import hmac
from datetime import datetime, timedelta
from typing import Annotated, Any, Literal

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from pydantic import BaseModel, Field

from ..clock import to_iso
from ..errors import TokenError, TokenNotFound
from ..generators.artifacts import Artifact, build_artifact
from ..generators.tokens import ARTIFACT_KINDS
from ..repository import EventRow, TokenRow
from ..runtime import CanaryRuntime
from ..scoring import ThreatInputs, threat_level, threat_score

MAX_EVENT_LIMIT = 500
DEFAULT_TOKEN_TTL_MINUTES = 10080


class CreateTokenRequest(BaseModel):
    """Payload for minting a new honeytoken."""

    kind: Literal["env", "credentials", "pdf", "docx", "sqlite"]
    label: str = Field(min_length=1, max_length=120)
    ttl_minutes: int = Field(default=DEFAULT_TOKEN_TTL_MINUTES, ge=1, le=525600)
    callback_host: str | None = Field(default=None, max_length=200)
    notes: str = Field(default="", max_length=500)


def _token_json(runtime: CanaryRuntime, record: TokenRow, now: datetime) -> dict[str, Any]:
    return {
        "id": record.id,
        "kind": record.kind,
        "label": record.label,
        "status": runtime.tokens.describe_status(record, now),
        "created_at": record.created_at,
        "expires_at": record.expires_at,
        "revoked_at": record.revoked_at,
        "callback_host": record.callback_host,
        "notes": record.notes,
    }


def _artifact_json(artifact: Artifact) -> dict[str, Any]:
    return {
        "kind": artifact.kind,
        "filename": artifact.filename,
        "media_type": artifact.media_type,
        "size_bytes": artifact.size_bytes,
        "content_base64": artifact.as_base64(),
    }


def _event_json(event: EventRow) -> dict[str, Any]:
    return {
        "id": event.id,
        "token_id": event.token_id,
        "token_kind": event.token_kind,
        "received_at": event.received_at,
        "peer_ip": event.peer_ip,
        "region": event.region,
        "method": event.method,
        "path": event.path,
        "status": event.status,
        "suppress_reason": event.suppress_reason,
        "user_agent": event.user_agent,
        "accept_language": event.accept_language,
        "fingerprint": event.fingerprint,
        "reverse_dns": event.reverse_dns,
        "scheme": event.scheme,
        "tls_version": event.tls_version,
        "tls_sni": event.tls_sni,
    }


def _admin_guard(runtime: CanaryRuntime):
    expected = runtime.settings.admin_token

    def guard(request: Request) -> None:
        if not expected:
            return
        header = request.headers.get("authorization", "")
        scheme, _, presented = header.partition(" ")
        presented_bytes = presented.strip().encode("utf-8", "replace")
        expected_bytes = expected.encode("utf-8")
        if scheme.lower() != "bearer" or not hmac.compare_digest(presented_bytes, expected_bytes):
            raise HTTPException(
                status_code=401,
                detail={"error": "unauthorized", "message": "a valid admin bearer token is required"},
            )

    return guard


def create_dashboard_router(runtime: CanaryRuntime) -> APIRouter:
    """Build the dashboard router bound to a runtime."""
    router = APIRouter(
        prefix="/api",
        tags=["dashboard"],
        dependencies=[Depends(_admin_guard(runtime))],
    )

    @router.get("/tokens")
    def list_tokens(
        kind: Annotated[
            str | None,
            Query(pattern="^(env|credentials|pdf|docx|sqlite)$"),
        ] = None,
        include_revoked: bool = True,
        limit: Annotated[int, Query(ge=1, le=1000)] = 200,
    ) -> dict[str, Any]:
        now = runtime.clock()
        rows = runtime.tokens.list(kind=kind, include_revoked=include_revoked, limit=limit)
        items = [_token_json(runtime, row, now) for row in rows]
        return {"items": items, "count": len(items)}

    @router.post("/tokens", status_code=201)
    def create_token(payload: CreateTokenRequest) -> dict[str, Any]:
        now = runtime.clock()
        minted = runtime.tokens.mint(
            kind=payload.kind,
            label=payload.label,
            ttl_minutes=payload.ttl_minutes,
            callback_host=payload.callback_host,
            notes=payload.notes,
        )
        artifact = build_artifact(
            kind=minted.kind,
            token=minted.value,
            beacon_base_url=runtime.settings.public_base_url,
            label=minted.record.label,
        )
        return {
            "token": _token_json(runtime, minted.record, now),
            "value": minted.value,
            "artifact": _artifact_json(artifact),
        }

    @router.post("/tokens/{token_id}/revoke")
    def revoke_token(token_id: str) -> dict[str, Any]:
        try:
            record = runtime.tokens.revoke(token_id)
        except TokenNotFound as exc:
            raise HTTPException(
                status_code=404,
                detail={"error": "token_not_found", "message": str(exc)},
            ) from exc
        return _token_json(runtime, record, runtime.clock())

    @router.get("/tokens/{token_id}/artifact")
    def token_artifact(token_id: str) -> dict[str, Any]:
        record = runtime.token_store.get(token_id)
        if record is None:
            raise HTTPException(
                status_code=404,
                detail={"error": "token_not_found", "message": f"no token with id {token_id!r}"},
            )
        try:
            value = runtime.tokens.export_token(token_id)
        except TokenError as exc:
            raise HTTPException(
                status_code=409,
                detail={"error": "token_unavailable", "message": str(exc)},
            ) from exc
        artifact = build_artifact(
            kind=record.kind,
            token=value,
            beacon_base_url=runtime.settings.public_base_url,
            label=record.label,
        )
        return {"token_id": token_id, "value": value, "artifact": _artifact_json(artifact)}

    @router.get("/events")
    def list_events(
        limit: Annotated[int, Query(ge=1, le=MAX_EVENT_LIMIT)] = 50,
        offset: Annotated[int, Query(ge=0, le=100000)] = 0,
        status: Annotated[str | None, Query(pattern="^(active|suppressed)$")] = None,
    ) -> dict[str, Any]:
        rows = runtime.events.list(limit=limit, offset=offset, status=status)
        items = [_event_json(row) for row in rows]
        return {"items": items, "count": len(items), "limit": limit, "offset": offset}

    @router.get("/stats")
    def get_stats() -> dict[str, Any]:
        now = runtime.clock()
        token_counts = runtime.token_store.counts(to_iso(now))
        event_totals = runtime.events.totals(to_iso(now - timedelta(hours=24)))
        alert_counts = runtime.alerts.status_counts()
        tarpit_summary = runtime.tarpit.summary()
        fingerprints = runtime.events.top_fingerprints(5)
        regions = runtime.events.top_regions(5)
        sparkline = runtime.events.hourly_counts(now, hours=24)
        distinct_tokens = runtime.events.distinct_active_tokens()
        distinct_fingerprints = runtime.events.distinct_fingerprints()
        inputs = ThreatInputs(
            active_events=event_totals["active"],
            suppressed_events=event_totals["suppressed"],
            distinct_tokens=distinct_tokens,
            distinct_fingerprints=distinct_fingerprints,
            tarpit_hits=tarpit_summary["hits"],
        )
        score = threat_score(inputs)
        return {
            "generated_at": to_iso(now),
            "tokens": {
                "total": token_counts["total"],
                "active": token_counts["active"],
                "revoked": token_counts["revoked"],
                "expired": token_counts["expired"],
                "by_kind": {kind: token_counts["by_kind"].get(kind, 0) for kind in ARTIFACT_KINDS},
            },
            "events": event_totals,
            "alerts": {
                "pending": alert_counts.get("pending", 0),
                "sent": alert_counts.get("sent", 0),
                "failed": alert_counts.get("failed", 0),
            },
            "tarpit": tarpit_summary,
            "top_fingerprints": fingerprints,
            "top_regions": regions,
            "sparkline_24h": sparkline,
            "distinct_tokens": distinct_tokens,
            "distinct_fingerprints": distinct_fingerprints,
            "threat_score": score,
            "threat_level": threat_level(score),
        }

    return router
