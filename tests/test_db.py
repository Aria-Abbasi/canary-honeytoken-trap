"""Database backend detection, schema and transaction behaviour."""

from __future__ import annotations

import sqlite3
import sys
from pathlib import Path

import pytest

from canary.clock import to_iso, utc_now
from canary.db import Database, load_psycopg, translate_placeholders
from canary.errors import BackendUnavailable, ConfigError


def _tables(path: Path) -> set[str]:
    connection = sqlite3.connect(path)
    try:
        rows = connection.execute("SELECT name FROM sqlite_master WHERE type = 'table'").fetchall()
    finally:
        connection.close()
    return {row[0] for row in rows}


def test_initialize_creates_schema_and_version(tmp_path: Path) -> None:
    db = Database(f"sqlite:///{tmp_path / 'schema.db'}")
    db.initialize()
    db.initialize()
    tables = _tables(tmp_path / "schema.db")
    assert {"schema_meta", "keys", "tokens", "events", "alerts", "tarpit_hits"} <= tables
    with db.session() as connection:
        row = db.execute(
            connection, "SELECT value FROM schema_meta WHERE key = 'schema_version'"
        ).fetchone()
    assert row["value"] == "1"


def test_wal_journal_mode_is_enabled(tmp_path: Path) -> None:
    db = Database(f"sqlite:///{tmp_path / 'wal.db'}")
    db.initialize()
    with db.session() as connection:
        mode = db.execute(connection, "PRAGMA journal_mode").fetchone()[0]
    assert mode.lower() == "wal"


def test_transaction_rolls_back_on_error(tmp_path: Path) -> None:
    db = Database(f"sqlite:///{tmp_path / 'tx.db'}")
    db.initialize()
    with pytest.raises(RuntimeError):
        with db.transaction() as connection:
            db.execute(
                connection,
                "INSERT INTO keys (key_id, secret, created_at) VALUES (?, ?, ?)",
                ("k99", b"secret", to_iso(utc_now())),
            )
            raise RuntimeError("abort")
    with db.session() as connection:
        row = db.execute(connection, "SELECT key_id FROM keys WHERE key_id = 'k99'").fetchone()
    assert row is None


def test_translate_placeholders_skips_string_literals() -> None:
    sql = "SELECT '?' AS literal, ? AS bound, \"weird?name\" FROM t WHERE a = ?"
    translated = translate_placeholders(sql)
    assert translated.count("%s") == 2
    assert "'?'" in translated
    assert '"weird?name"' in translated


def test_unsupported_database_scheme_is_rejected() -> None:
    with pytest.raises(ConfigError):
        Database("mysql://localhost/canary")


def test_postgres_loader_reports_missing_driver(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setitem(sys.modules, "psycopg", None)
    with pytest.raises(BackendUnavailable) as excinfo:
        load_psycopg()
    assert "psycopg" in str(excinfo.value)


def test_insert_returning_id_increments(tmp_path: Path) -> None:
    db = Database(f"sqlite:///{tmp_path / 'ids.db'}")
    db.initialize()
    with db.session() as connection:
        first = db.insert_returning_id(
            connection,
            "INSERT INTO tarpit_hits (peer_ip, endpoint, step, delay_ms, received_at) "
            "VALUES (?, ?, ?, ?, ?)",
            ("127.0.0.1", "s3/buckets", 0, 1, to_iso(utc_now())),
        )
        second = db.insert_returning_id(
            connection,
            "INSERT INTO tarpit_hits (peer_ip, endpoint, step, delay_ms, received_at) "
            "VALUES (?, ?, ?, ?, ?)",
            ("127.0.0.1", "s3/buckets", 1, 2, to_iso(utc_now())),
        )
    assert first >= 1
    assert second == first + 1


def test_ping_reports_health(tmp_path: Path) -> None:
    db = Database(f"sqlite:///{tmp_path / 'ping.db'}")
    db.initialize()
    assert db.ping() is True
