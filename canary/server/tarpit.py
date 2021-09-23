"""Tarpit control plane.

The four synthetic endpoints imitate an internal cloud inventory API. Responses
are deterministic per seed so repeated probing returns a consistent account
instead of obvious noise. Every hit is recorded, then the response is delayed by

    delay = min(base_ms * growth ** step, cap_ms)

where step is the number of prior hits from that address inside the rolling
window. The per-IP counter is a bounded LRU (10k entries by default) protected by
a lock, and the sleep function is injectable so tests never wait.
"""

from __future__ import annotations

import asyncio
import logging
import random
import secrets
import time
from collections.abc import Awaitable, Callable
from datetime import UTC, datetime, timedelta
from typing import TYPE_CHECKING, Any

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse

from ..clock import to_iso
from ..config import Settings
from ..rate_limit import RateTracker
from ..repository import TarpitStore
from .fingerprint import parse_trusted_networks, resolve_client_ip

if TYPE_CHECKING:
    from ..runtime import CanaryRuntime

logger = logging.getLogger(__name__)

REGIONS = ("us-east-1", "us-west-2", "eu-west-1", "eu-central-1", "ap-southeast-2")
INSTANCE_TYPES = ("m5.large", "m5.xlarge", "c5.2xlarge", "t3.medium", "r5.large", "i3.large")
INSTANCE_STATES = ("running", "running", "running", "stopped")
INVENTORY_BASE = datetime(2021, 9, 1, tzinfo=UTC)


def delay_ms(step: int, base_ms: int, growth: float, cap_ms: int) -> int:
    """Compute the progressive delay for a request step."""
    safe_step = max(0, step)
    raw = base_ms * (growth ** safe_step)
    return int(min(raw, cap_ms))


def _rng(seed: int, endpoint: str) -> random.Random:
    return random.Random(f"{seed}:{endpoint}")


def _timestamp(rng: random.Random, max_days: int = 420) -> str:
    moment = INVENTORY_BASE + timedelta(
        days=rng.randrange(0, max_days),
        hours=rng.randrange(0, 24),
        minutes=rng.randrange(0, 60),
    )
    return to_iso(moment)


def _buckets(rng: random.Random, account_id: str) -> list[dict[str, Any]]:
    prefixes = (
        "acme-prod-logs",
        "acme-staging-assets",
        "billing-archive-eu",
        "terraform-state-prod",
        "analytics-raw-us",
        "backup-vault-2021",
    )
    items: list[dict[str, Any]] = []
    for index, prefix in enumerate(prefixes):
        region = rng.choice(REGIONS)
        items.append(
            {
                "name": f"{prefix}-{rng.randrange(1000, 9999)}",
                "region": region,
                "creation_date": _timestamp(rng),
                "versioning_enabled": rng.random() < 0.6,
                "object_lock_enabled": index % 3 == 0,
                "size_bytes": rng.randrange(10**7, 10**12),
                "object_count": rng.randrange(1200, 9000000),
                "owner_account_id": account_id,
            }
        )
    return items


def _iam_users(rng: random.Random, account_id: str) -> list[dict[str, Any]]:
    names = (
        "billing-sync",
        "reporting-reader",
        "stripe-bridge",
        "warehouse-loader",
        "ops-breakglass",
        "ci-deployer",
        "sre-oncall",
        "audit-reader",
    )
    items: list[dict[str, Any]] = []
    for name in names:
        suffix = "".join(rng.choice("ABCDEFGHIJKLMNOPQRSTUVWXYZ234567") for _ in range(16))
        items.append(
            {
                "user_name": name,
                "user_id": f"AIDA{suffix}",
                "arn": f"arn:aws:iam::{account_id}:user/{name}",
                "create_date": _timestamp(rng),
                "mfa_enabled": rng.random() < 0.5,
                "access_key_count": rng.randrange(0, 3),
                "groups": ["billing-operators"] if "billing" in name else ["readonly-auditors"],
            }
        )
    return items


def _secrets(rng: random.Random, account_id: str) -> list[dict[str, Any]]:
    names = (
        "prod/billing/stripe",
        "prod/billing/database",
        "prod/warehouse/redshift",
        "prod/notifications/sendgrid",
        "staging/billing/stripe",
        "prod/ops/pagerduty",
    )
    items: list[dict[str, Any]] = []
    for name in names:
        last_rotated = INVENTORY_BASE - timedelta(days=rng.randrange(1, 300))
        items.append(
            {
                "name": name,
                "arn": f"arn:aws:secretsmanager:us-east-1:{account_id}:secret:{name}",
                "rotation_enabled": rng.random() < 0.75,
                "rotation_days": rng.choice((30, 60, 90)),
                "last_rotated": to_iso(last_rotated),
                "next_rotation": to_iso(last_rotated + timedelta(days=rng.choice((30, 60, 90)))),
                "kms_key_id": f"alias/{name.split('/')[-1]}-key",
            }
        )
    return items


def _instances(rng: random.Random, account_id: str) -> list[dict[str, Any]]:
    items: list[dict[str, Any]] = []
    for index in range(6):
        region = rng.choice(REGIONS)
        items.append(
            {
                "instance_id": f"i-{rng.getrandbits(48):012x}",
                "instance_type": rng.choice(INSTANCE_TYPES),
                "state": rng.choice(INSTANCE_STATES),
                "availability_zone": f"{region}{rng.choice(('a', 'b', 'c'))}",
                "private_ip": f"10.0.{index + 1}.{rng.randrange(10, 250)}",
                "launch_time": _timestamp(rng, 300),
                "tags": {
                    "Name": f"billing-worker-{index + 1}",
                    "Environment": "prod" if index % 2 == 0 else "staging",
                    "Owner": "billing-platform",
                },
                "owner_account_id": account_id,
            }
        )
    return items


_INVENTORY_BUILDERS: dict[str, Callable[[random.Random, str], list[dict[str, Any]]]] = {
    "s3/buckets": _buckets,
    "iam/users": _iam_users,
    "secrets": _secrets,
    "ec2/instances": _instances,
}


def build_inventory(
    endpoint: str,
    *,
    seed: int,
    account_id: str,
    generated_at: str,
) -> dict[str, Any]:
    """Build a deterministic synthetic inventory response."""
    builder = _INVENTORY_BUILDERS.get(endpoint)
    if builder is None:
        raise ValueError(f"unknown tarpit endpoint {endpoint!r}")
    rng = _rng(seed, endpoint)
    items = builder(rng, account_id)
    return {
        "account_id": account_id,
        "endpoint": f"/api/v1/{endpoint}",
        "generated_at": generated_at,
        "region": "us-east-1",
        "items": items,
        "total_count": len(items),
        "next_token": None,
        "request_charge_units": len(items),
    }


def create_tarpit_router(
    runtime: CanaryRuntime,
    *,
    tracker: RateTracker | None = None,
    sleep: Callable[[float], Awaitable[None]] = asyncio.sleep,
    monotonic: Callable[[], float] = time.monotonic,
) -> APIRouter:
    """Build the tarpit router bound to a runtime."""
    settings: Settings = runtime.settings
    store = TarpitStore(runtime.db)
    active_tracker = tracker or runtime.tracker
    trusted_networks = parse_trusted_networks(settings.trusted_proxies)
    router = APIRouter(tags=["tarpit"])

    async def handle(endpoint: str, request: Request) -> JSONResponse:
        peer_ip = request.client.host if request.client else "unknown"
        forwarded_for = request.headers.get("x-forwarded-for")
        client_ip = resolve_client_ip(peer_ip, forwarded_for, trusted_networks)
        step = active_tracker.step(client_ip, monotonic())
        delay = delay_ms(step, settings.tarpit_base_ms, settings.tarpit_growth, settings.tarpit_cap_ms)
        now = runtime.clock()
        try:
            store.record(
                peer_ip=client_ip,
                endpoint=endpoint,
                step=step,
                delay_ms=delay,
                user_agent=(request.headers.get("user-agent") or "")[:512] or None,
                received_at=to_iso(now),
            )
        except Exception:
            logger.exception("tarpit_hit_record_failed", extra={"context": {"endpoint": endpoint}})
        if delay > 0:
            await sleep(delay / 1000)
        payload = build_inventory(
            endpoint,
            seed=settings.tarpit_seed,
            account_id=settings.tarpit_account_id,
            generated_at=to_iso(now),
        )
        logger.info(
            "tarpit_hit",
            extra={
                "context": {
                    "endpoint": endpoint,
                    "peer_ip": client_ip,
                    "step": step,
                    "delay_ms": delay,
                }
            },
        )
        return JSONResponse(
            payload,
            headers={"Cache-Control": "no-store", "X-Request-Id": f"req_{secrets.token_hex(8)}"},
        )

    @router.get("/api/v1/s3/buckets")
    async def s3_buckets(request: Request) -> JSONResponse:
        return await handle("s3/buckets", request)

    @router.get("/api/v1/iam/users")
    async def iam_users(request: Request) -> JSONResponse:
        return await handle("iam/users", request)

    @router.get("/api/v1/secrets")
    async def secrets_endpoint(request: Request) -> JSONResponse:
        return await handle("secrets", request)

    @router.get("/api/v1/ec2/instances")
    async def ec2_instances(request: Request) -> JSONResponse:
        return await handle("ec2/instances", request)

    return router