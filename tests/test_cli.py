"""CLI commands: plant, list, revoke, rotate-key and events."""

from __future__ import annotations

import re
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from typer.testing import CliRunner

from canary.cli import app
from canary.config import Settings
from canary.runtime import CanaryRuntime
from server.app import create_app

TOKEN_PATTERN = re.compile(r"cnry_[0-9a-f]{8}_[A-Z2-7]{26}")


@pytest.fixture()
def cli_env(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    monkeypatch.setenv("CANARY_DATABASE_URL", f"sqlite:///{tmp_path / 'cli.db'}")
    monkeypatch.setenv("CANARY_PUBLIC_BASE_URL", "http://canary.example.test")
    monkeypatch.setenv("CANARY_LOG_LEVEL", "ERROR")
    monkeypatch.setenv("CANARY_REVERSE_DNS", "false")
    monkeypatch.setenv("COLUMNS", "200")
    return tmp_path


def runner() -> CliRunner:
    return CliRunner()


def test_plant_writes_a_real_artifact_and_list_shows_it(cli_env: Path) -> None:
    result = runner().invoke(
        app,
        ["plant", "--kind", "env", "--label", "billing worker", "--out", str(cli_env / "decoys")],
    )
    assert result.exit_code == 0, result.output
    match = TOKEN_PATTERN.search(result.output)
    assert match is not None
    artifact = cli_env / "decoys" / "production.env"
    assert artifact.is_file()
    assert match.group(0).encode() in artifact.read_bytes()
    listing = runner().invoke(app, ["list"])
    assert listing.exit_code == 0
    assert "billing worker" in listing.output
    assert "active" in listing.output


def test_plant_rejects_an_unknown_kind(cli_env: Path) -> None:
    result = runner().invoke(
        app,
        ["plant", "--kind", "executable", "--label", "nope", "--out", str(cli_env / "out")],
    )
    assert result.exit_code == 2
    assert "unsupported artifact kind" in result.output


def test_revoke_and_active_only_filter(cli_env: Path) -> None:
    plant = runner().invoke(
        app,
        ["plant", "--kind", "pdf", "--label", "revoke cli", "--out", str(cli_env / "out")],
    )
    match = TOKEN_PATTERN.search(plant.output)
    assert match is not None
    token_id = match.group(0).split("_")[1]
    revoke = runner().invoke(app, ["revoke", token_id])
    assert revoke.exit_code == 0, revoke.output
    assert "Revoked" in revoke.output
    listing = runner().invoke(app, ["list"])
    assert "revoked" in listing.output
    active_only = runner().invoke(app, ["list", "--active-only"])
    assert "No tokens planted yet" in active_only.output


def test_rotate_key_preserves_existing_tokens(cli_env: Path) -> None:
    plant = runner().invoke(
        app,
        ["plant", "--kind", "env", "--label", "rotate", "--out", str(cli_env / "out")],
    )
    match = TOKEN_PATTERN.search(plant.output)
    assert match is not None
    rotate = runner().invoke(app, ["rotate-key"])
    assert rotate.exit_code == 0, rotate.output
    assert "k2" in rotate.output
    runtime = CanaryRuntime.build(Settings.from_env())
    assert runtime.tokens.verify(match.group(0)).id == match.group(0).split("_")[1]


def test_events_command_lists_captured_beacons(cli_env: Path) -> None:
    settings = Settings.from_env()
    runtime = CanaryRuntime.build(settings)
    minted = runtime.tokens.mint(kind="env", label="cli event")
    with TestClient(create_app(settings), client=("127.0.0.1", 50000)) as client:
        response = client.get(f"/b/{minted.value}.gif", headers={"user-agent": "probe/1.0"})
    assert response.status_code == 200
    result = runner().invoke(app, ["events"])
    assert result.exit_code == 0, result.output
    assert minted.token_id in result.output
    assert "active" in result.output
    assert "LOOPBACK" in result.output


def test_list_reports_an_empty_inventory(cli_env: Path) -> None:
    result = runner().invoke(app, ["list"])
    assert result.exit_code == 0
    assert "No tokens planted yet" in result.output
