"""Dashboard JSON API: inventory, revocation, events and statistics."""

from __future__ import annotations

import base64
from pathlib import Path

from fastapi.testclient import TestClient

from canary.generators.tokens import ARTIFACT_KINDS
from conftest import build_settings


def create_token(client: TestClient, **overrides):
    payload = {"kind": "env", "label": "api token", "ttl_minutes": 60}
    payload.update(overrides)
    return client.post("/api/tokens", json=payload)


def test_create_token_returns_value_and_artifact(client: TestClient) -> None:
    response = create_token(client)
    assert response.status_code == 201
    body = response.json()
    assert body["value"].startswith("cnry_")
    assert body["token"]["kind"] == "env"
    assert body["token"]["status"] == "active"
    assert body["token"]["expires_at"] is not None
    artifact = body["artifact"]
    assert artifact["filename"] == "production.env"
    assert artifact["media_type"].startswith("text/plain")
    content = base64.b64decode(artifact["content_base64"])
    assert len(content) == artifact["size_bytes"]
    assert body["value"].encode() in content
    assert content.startswith(b"#")


def test_created_token_appears_in_the_inventory(client: TestClient) -> None:
    created = create_token(client, kind="pdf", label="vendor statement").json()
    listing = client.get("/api/tokens").json()
    assert listing["count"] == 1
    item = listing["items"][0]
    assert item["id"] == created["token"]["id"]
    assert item["kind"] == "pdf"
    assert item["label"] == "vendor statement"


def test_revocation_updates_state_and_suppresses_beacons(client: TestClient) -> None:
    created = create_token(client, kind="credentials", label="revoke me").json()
    token_id = created["token"]["id"]
    revoke = client.post(f"/api/tokens/{token_id}/revoke")
    assert revoke.status_code == 200
    assert revoke.json()["status"] == "revoked"
    assert revoke.json()["revoked_at"] is not None
    assert client.get(f"/b/{created['value']}.gif").status_code == 200
    event = client.get("/api/events").json()["items"][0]
    assert event["status"] == "suppressed"
    assert event["suppress_reason"] == "revoked-token"
    assert event["token_id"] == token_id


def test_inventory_filters_by_kind_and_revocation(client: TestClient) -> None:
    env_token = create_token(client, kind="env", label="env one").json()
    create_token(client, kind="pdf", label="pdf one")
    client.post(f"/api/tokens/{env_token['token']['id']}/revoke")
    assert client.get("/api/tokens?kind=pdf").json()["count"] == 1
    active_only = client.get("/api/tokens?include_revoked=false").json()
    assert active_only["count"] == 1
    assert active_only["items"][0]["kind"] == "pdf"


def test_request_validation_rejects_bad_payloads(client: TestClient) -> None:
    assert create_token(client, kind="binary").status_code == 422
    assert create_token(client, ttl_minutes=0).status_code == 422
    assert create_token(client, ttl_minutes=600000).status_code == 422
    blank = create_token(client, label="   ")
    assert blank.status_code == 400
    assert blank.json()["error"] == "TokenValidationError"


def test_artifact_regeneration_matches_the_minted_file(client: TestClient) -> None:
    created = create_token(client, kind="docx", label="download me").json()
    token_id = created["token"]["id"]
    artifact = client.get(f"/api/tokens/{token_id}/artifact")
    assert artifact.status_code == 200
    payload = artifact.json()
    assert payload["value"] == created["value"]
    assert payload["artifact"]["content_base64"] == created["artifact"]["content_base64"]


def test_events_are_newest_first_and_validate_pagination(client: TestClient) -> None:
    first = create_token(client, kind="env", label="first").json()
    second = create_token(client, kind="pdf", label="second").json()
    client.get(f"/b/{first['value']}.gif", headers={"user-agent": "probe/1.0"})
    client.get(f"/t/{second['value']}")
    listing = client.get("/api/events?limit=2").json()
    assert listing["count"] == 2
    assert listing["items"][0]["token_id"] == second["token"]["id"]
    assert listing["items"][1]["token_id"] == first["token"]["id"]
    assert client.get("/api/events?limit=0").status_code == 422
    assert client.get("/api/events?limit=501").status_code == 422
    assert client.get("/api/events?status=bogus").status_code == 422
    active = client.get("/api/events?status=active").json()
    assert active["count"] == 2


def test_stats_expose_counts_sparkline_and_score(client: TestClient) -> None:
    initial = client.get("/api/stats").json()
    assert initial["tokens"]["total"] == 0
    assert initial["threat_score"] == 0
    assert initial["threat_level"] == "low"
    assert initial["alerts"] == {"pending": 0, "sent": 0, "failed": 0}
    assert set(initial["tokens"]["by_kind"]) == set(ARTIFACT_KINDS)
    created = create_token(client, kind="sqlite", label="stats").json()
    client.get(f"/b/{created['value']}.png", headers={"user-agent": "probe/1.0"})
    stats = client.get("/api/stats").json()
    assert stats["tokens"]["total"] == 1
    assert stats["tokens"]["by_kind"]["sqlite"] == 1
    assert stats["events"]["active"] == 1
    assert stats["distinct_tokens"] == 1
    assert stats["distinct_fingerprints"] == 1
    assert 0 <= stats["threat_score"] <= 100
    assert stats["threat_level"] in {"low", "elevated", "high", "critical"}
    assert len(stats["sparkline_24h"]) == 24
    assert all(set(bucket) == {"hour_start", "count"} for bucket in stats["sparkline_24h"])
    assert sum(bucket["count"] for bucket in stats["sparkline_24h"]) == 1
    assert stats["top_fingerprints"][0]["count"] == 1


def test_admin_token_guards_the_api_but_not_the_beacon(tmp_path: Path, client_factory) -> None:
    settings = build_settings(tmp_path, CANARY_ADMIN_TOKEN="admin-token-for-tests")
    with client_factory(settings) as client:
        assert client.get("/api/stats").status_code == 401
        assert client.get("/api/stats", headers={"authorization": "Bearer wrong"}).status_code == 401
        assert (
            client.get("/api/stats", headers={"authorization": "Bearer "}).status_code == 401
        )
        authorized = client.get(
            "/api/stats", headers={"authorization": "Bearer admin-token-for-tests"}
        )
        assert authorized.status_code == 200
        runtime = client.app.state.canary
        minted = runtime.tokens.mint(kind="env", label="public beacon")
        assert client.get(f"/b/{minted.value}.gif").status_code == 200
        assert client.get("/healthz").status_code == 200


def test_missing_tokens_return_structured_404s(client: TestClient) -> None:
    revoke = client.post("/api/tokens/deadbeef/revoke")
    assert revoke.status_code == 404
    assert revoke.json()["detail"]["error"] == "token_not_found"
    artifact = client.get("/api/tokens/deadbeef/artifact")
    assert artifact.status_code == 404
    assert artifact.json()["detail"]["error"] == "token_not_found"


def test_empty_inventory_returns_an_empty_list(client: TestClient) -> None:
    response = client.get("/api/tokens")
    assert response.status_code == 200
    assert response.json() == {"items": [], "count": 0}
