"""Tarpit delay progression, bounded rate tracking and synthetic inventory."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from canary.rate_limit import RateTracker
from canary.runtime import CanaryRuntime
from canary.server.tarpit import build_inventory, create_tarpit_router, delay_ms
from conftest import build_settings

ENDPOINTS = ("s3/buckets", "iam/users", "secrets", "ec2/instances")


def test_delay_formula_is_monotonic_and_capped() -> None:
    base, growth, cap = 120, 1.45, 4000
    delays = [delay_ms(step, base, growth, cap) for step in range(14)]
    assert delays[0] == base
    assert delays == sorted(delays)
    assert delays[1] > delays[0]
    assert delays[2] == int(base * growth**2)
    assert max(delays) == cap
    assert delay_ms(1000, base, growth, cap) == cap
    assert delay_ms(-5, base, growth, cap) == base


def test_tracker_counts_prior_hits_and_prunes_the_window() -> None:
    tracker = RateTracker(window_seconds=10, max_ips=5)
    assert tracker.step("client", now=100.0) == 0
    assert tracker.step("client", now=101.0) == 1
    assert tracker.step("client", now=102.0) == 2
    assert tracker.step("client", now=120.0) == 0
    assert tracker.step("other", now=120.0) == 0
    assert tracker.tracked_ips() == 2
    tracker.reset()
    assert tracker.tracked_ips() == 0


def test_tracker_evicts_least_recently_used_addresses() -> None:
    tracker = RateTracker(window_seconds=60, max_ips=2)
    tracker.step("198.51.100.1", now=1.0)
    tracker.step("198.51.100.2", now=2.0)
    tracker.step("198.51.100.3", now=3.0)
    assert tracker.tracked_ips() == 2
    assert tracker.evictions() == 1
    tracker.step("198.51.100.2", now=4.0)
    tracker.step("198.51.100.4", now=5.0)
    assert tracker.evictions() == 2
    assert tracker.snapshot() == {"tracked_ips": 2, "evictions": 2}


def test_inventory_is_deterministic_and_schema_stable() -> None:
    first = build_inventory(
        "s3/buckets", seed=7, account_id="4172-8801-9930", generated_at="2021-09-14T08:00:00Z"
    )
    second = build_inventory(
        "s3/buckets", seed=7, account_id="4172-8801-9930", generated_at="2021-09-14T08:00:00Z"
    )
    assert first == second
    assert first["endpoint"] == "/api/v1/s3/buckets"
    assert first["total_count"] == len(first["items"]) == 6
    assert first["next_token"] is None
    assert first["account_id"] == "4172-8801-9930"
    assert all(item["name"] for item in first["items"])
    assert len({item["name"] for item in first["items"]}) == 6


def test_all_endpoints_return_distinct_inventory_shapes() -> None:
    shapes: dict[str, set[str]] = {}
    for endpoint in ENDPOINTS:
        payload = build_inventory(
            endpoint, seed=11, account_id="acct", generated_at="2021-09-14T08:00:00Z"
        )
        assert payload["items"]
        assert payload["endpoint"] == f"/api/v1/{endpoint}"
        shapes[endpoint] = set(payload["items"][0])
    assert shapes["s3/buckets"] != shapes["iam/users"]
    assert shapes["secrets"] != shapes["ec2/instances"]
    assert "instance_id" in shapes["ec2/instances"]
    assert "arn" in shapes["secrets"]


def test_unknown_endpoint_is_rejected() -> None:
    with pytest.raises(ValueError):
        build_inventory("lambda/functions", seed=1, account_id="acct", generated_at="now")


def make_tarpit_client(
    runtime: CanaryRuntime,
    sleeps: list[float],
    *,
    client_ip: str = "198.51.100.10",
    tracker: RateTracker | None = None,
) -> TestClient:
    async def record_sleep(seconds: float) -> None:
        sleeps.append(seconds)

    app = FastAPI()
    app.include_router(create_tarpit_router(runtime, tracker=tracker, sleep=record_sleep))
    return TestClient(app, client=(client_ip, 5000))


def test_router_applies_progressive_delays_and_records_hits(tmp_path: Path) -> None:
    settings = build_settings(tmp_path, CANARY_TARPIT_GROWTH="2.0", CANARY_TARPIT_CAP_MS="5")
    runtime = CanaryRuntime.build(settings)
    sleeps: list[float] = []
    with make_tarpit_client(runtime, sleeps) as client:
        first = client.get("/api/v1/s3/buckets")
        second = client.get("/api/v1/s3/buckets")
        third = client.get("/api/v1/s3/buckets")
    assert first.status_code == second.status_code == third.status_code == 200
    assert first.json()["items"] == third.json()["items"]
    assert first.headers["x-request-id"] != second.headers["x-request-id"]
    assert "x-canary-delay-ms" not in first.headers
    assert sleeps == [0.001, 0.002, 0.004]
    with runtime.db.session() as connection:
        rows = runtime.db.execute(
            connection,
            "SELECT peer_ip, endpoint, step, delay_ms, user_agent FROM tarpit_hits ORDER BY id",
        ).fetchall()
    assert [row["step"] for row in rows] == [0, 1, 2]
    assert [row["delay_ms"] for row in rows] == [1, 2, 4]
    assert {row["peer_ip"] for row in rows} == {"198.51.100.10"}
    assert runtime.tarpit.summary()["hits"] == 3


def test_router_tracks_addresses_independently(tmp_path: Path) -> None:
    settings = build_settings(tmp_path, CANARY_TARPIT_GROWTH="2.0")
    runtime = CanaryRuntime.build(settings)
    sleeps: list[float] = []
    tracker = RateTracker(window_seconds=300, max_ips=10)
    with make_tarpit_client(runtime, sleeps, client_ip="198.51.100.10", tracker=tracker) as first:
        with make_tarpit_client(runtime, sleeps, client_ip="198.51.100.20", tracker=tracker) as second:
            first.get("/api/v1/iam/users")
            first.get("/api/v1/iam/users")
            second.get("/api/v1/iam/users")
    with runtime.db.session() as connection:
        rows = runtime.db.execute(
            connection,
            "SELECT peer_ip, step FROM tarpit_hits ORDER BY id",
        ).fetchall()
    assert [(row["peer_ip"], row["step"]) for row in rows] == [
        ("198.51.100.10", 0),
        ("198.51.100.10", 1),
        ("198.51.100.20", 0),
    ]


def test_router_serves_every_endpoint_with_user_agent_recorded(tmp_path: Path) -> None:
    settings = build_settings(tmp_path)
    runtime = CanaryRuntime.build(settings)
    sleeps: list[float] = []
    with make_tarpit_client(runtime, sleeps) as client:
        payloads: dict[str, Any] = {}
        for endpoint in ENDPOINTS:
            response = client.get(
                f"/api/v1/{endpoint}",
                headers={"user-agent": "cloud-sync/2.1", "authorization": "Bearer probe"},
            )
            assert response.status_code == 200
            payloads[endpoint] = response.json()
    assert set(payloads) == set(ENDPOINTS)
    assert all(payload["items"] for payload in payloads.values())
    with runtime.db.session() as connection:
        row = runtime.db.execute(
            connection, "SELECT user_agent FROM tarpit_hits ORDER BY id LIMIT 1"
        ).fetchone()
    assert row["user_agent"] == "cloud-sync/2.1"


def test_router_honours_a_trusted_forwarded_address(tmp_path: Path) -> None:
    settings = build_settings(tmp_path)
    runtime = CanaryRuntime.build(settings)
    sleeps: list[float] = []
    with make_tarpit_client(runtime, sleeps, client_ip="127.0.0.1") as client:
        client.get("/api/v1/secrets", headers={"x-forwarded-for": "8.8.8.8"})
    with runtime.db.session() as connection:
        row = runtime.db.execute(
            connection, "SELECT peer_ip FROM tarpit_hits ORDER BY id LIMIT 1"
        ).fetchone()
    assert row["peer_ip"] == "8.8.8.8"
