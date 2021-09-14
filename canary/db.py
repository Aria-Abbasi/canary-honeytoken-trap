"""SQLite (WAL) persistence with an optional PostgreSQL backend.

The platform issues one short lived connection per operation. SQLite runs in WAL
mode so readers never block the beacon writer, and write transactions use
BEGIN IMMEDIATE to avoid deferred lock upgrades. The optional PostgreSQL path is
import guarded and reuses the same portable SQL; question mark placeholders are
translated to psycopg's pyformat style.
"""

from __future__ import annotations

import logging
import sqlite3
import threading
from collections.abc import Iterator, Sequence
from contextlib import contextmanager
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from .errors import BackendUnavailable, ConfigError, DatabaseError

logger = logging.getLogger(__name__)

SQLITE_PREFIX = "sqlite:///"
POSTGRES_SCHEMES = frozenset({"postgresql", "postgres"})
SCHEMA_VERSION = 1
CONNECTION_TIMEOUT_SECONDS = 5.0
BUSY_TIMEOUT_MS = 5000


def is_unique_violation(exc: BaseException) -> bool:
    """Return True for SQLite or psycopg unique-constraint violations."""
    if isinstance(exc, sqlite3.IntegrityError):
        return True
    return getattr(exc, "sqlstate", None) == "23505"


def detect_backend(database_url: str) -> str:
    """Return 'sqlite' or 'postgres' for a supported database URL."""
    if database_url.startswith(SQLITE_PREFIX):
        return "sqlite"
    scheme = urlsplit(database_url).scheme.lower()
    if scheme in POSTGRES_SCHEMES:
        return "postgres"
    raise ConfigError(
        [
            "CANARY_DATABASE_URL: unsupported scheme "
            f"{scheme or database_url!r}; use sqlite:/// or postgresql://"
        ]
    )


def sqlite_path_from_url(database_url: str) -> Path:
    """Resolve the SQLite file path; relative paths follow the working directory."""
    if not database_url.startswith(SQLITE_PREFIX):
        raise ConfigError(["CANARY_DATABASE_URL: not a SQLite URL"])
    raw = database_url[len(SQLITE_PREFIX) :]
    if not raw or raw == ":memory:":
        raise ConfigError(["CANARY_DATABASE_URL: SQLite deployments require a file path"])
    path = Path(raw)
    return path if path.is_absolute() else Path.cwd() / path


def translate_placeholders(sql: str) -> str:
    """Translate question mark placeholders to psycopg style, skipping literals."""
    output: list[str] = []
    index = 0
    quote: str | None = None
    length = len(sql)
    while index < length:
        char = sql[index]
        if quote is not None:
            output.append(char)
            if char == quote:
                if index + 1 < length and sql[index + 1] == quote:
                    output.append(sql[index + 1])
                    index += 2
                    continue
                quote = None
            elif char == "\\" and quote == "'" and index + 1 < length:
                output.append(sql[index + 1])
                index += 2
                continue
            index += 1
            continue
        if char in {"'", '"'}:
            quote = char
            output.append(char)
            index += 1
            continue
        if char == "?":
            output.append("%s")
            index += 1
            continue
        output.append(char)
        index += 1
    return "".join(output)


def load_psycopg() -> tuple[Any, Any]:
    """Import psycopg lazily, raising an actionable error when it is absent."""
    try:
        import psycopg
        from psycopg.rows import dict_row
    except ImportError as exc:
        raise BackendUnavailable(
            "PostgreSQL support requires psycopg; install canary-honeytoken-trap[postgres]"
        ) from exc
    return psycopg, dict_row


def schema_statements(backend: str) -> list[str]:
    """Return the portable DDL for the requested backend."""
    if backend not in {"sqlite", "postgres"}:
        raise DatabaseError(f"unsupported backend {backend!r}")
    blob_type = "BLOB" if backend == "sqlite" else "BYTEA"
    serial = "INTEGER PRIMARY KEY AUTOINCREMENT" if backend == "sqlite" else "BIGSERIAL PRIMARY KEY"
    return [
        """
        CREATE TABLE IF NOT EXISTS schema_meta (
            key TEXT PRIMARY KEY,
            value TEXT NOT NULL
        )
        """,
        f"""
        CREATE TABLE IF NOT EXISTS keys (
            key_id TEXT PRIMARY KEY,
            secret {blob_type} NOT NULL,
            created_at TEXT NOT NULL,
            retired_at TEXT
        )
        """,
        """
        CREATE TABLE IF NOT EXISTS tokens (
            id TEXT PRIMARY KEY,
            key_id TEXT NOT NULL,
            kind TEXT NOT NULL,
            label TEXT NOT NULL,
            issued_minute INTEGER NOT NULL,
            created_at TEXT NOT NULL,
            expires_at TEXT,
            revoked_at TEXT,
            callback_host TEXT,
            notes TEXT NOT NULL DEFAULT ''
        )
        """,
        f"""
        CREATE TABLE IF NOT EXISTS events (
            id {serial},
            token_id TEXT,
            token_kind TEXT,
            received_at TEXT NOT NULL,
            peer_ip TEXT NOT NULL,
            forwarded_for TEXT,
            reverse_dns TEXT,
            method TEXT NOT NULL,
            path TEXT NOT NULL,
            query_string TEXT,
            user_agent TEXT,
            accept TEXT,
            accept_language TEXT,
            accept_encoding TEXT,
            referer TEXT,
            region TEXT NOT NULL,
            fingerprint TEXT NOT NULL,
            headers_json TEXT NOT NULL,
            scheme TEXT,
            tls_version TEXT,
            tls_sni TEXT,
            status TEXT NOT NULL CHECK (status IN ('active', 'suppressed')),
            suppress_reason TEXT
        )
        """,
        f"""
        CREATE TABLE IF NOT EXISTS alerts (
            id {serial},
            event_id INTEGER NOT NULL,
            channel TEXT NOT NULL,
            status TEXT NOT NULL CHECK (status IN ('pending', 'sent', 'failed')),
            attempts INTEGER NOT NULL DEFAULT 0,
            last_error TEXT,
            created_at TEXT NOT NULL,
            updated_at TEXT NOT NULL
        )
        """,
        f"""
        CREATE TABLE IF NOT EXISTS tarpit_hits (
            id {serial},
            peer_ip TEXT NOT NULL,
            endpoint TEXT NOT NULL,
            step INTEGER NOT NULL,
            delay_ms INTEGER NOT NULL,
            user_agent TEXT,
            received_at TEXT NOT NULL
        )
        """,
        "CREATE INDEX IF NOT EXISTS idx_tokens_created_at ON tokens (created_at)",
        "CREATE INDEX IF NOT EXISTS idx_events_token_id ON events (token_id)",
        "CREATE INDEX IF NOT EXISTS idx_events_received_at ON events (received_at)",
        "CREATE INDEX IF NOT EXISTS idx_events_fingerprint ON events (fingerprint)",
        "CREATE INDEX IF NOT EXISTS idx_events_status ON events (status)",
        "CREATE INDEX IF NOT EXISTS idx_alerts_event_id ON alerts (event_id)",
        "CREATE INDEX IF NOT EXISTS idx_alerts_status ON alerts (status)",
        "CREATE INDEX IF NOT EXISTS idx_tarpit_peer_ip ON tarpit_hits (peer_ip)",
        "CREATE INDEX IF NOT EXISTS idx_tarpit_received_at ON tarpit_hits (received_at)",
    ]


class Database:
    """Connection factory and schema owner for SQLite or PostgreSQL."""

    def __init__(self, database_url: str) -> None:
        self.database_url = database_url
        self.backend = detect_backend(database_url)
        self._sqlite_path: Path | None = (
            sqlite_path_from_url(database_url) if self.backend == "sqlite" else None
        )
        self._initialised = False
        self._init_lock = threading.Lock()

    @property
    def sqlite_path(self) -> Path:
        if self._sqlite_path is None:
            raise DatabaseError("SQLite path is only available for SQLite databases")
        return self._sqlite_path

    def _connect_postgres(self) -> Any:
        psycopg, dict_row = load_psycopg()
        try:
            return psycopg.connect(
                self.database_url,
                autocommit=True,
                connect_timeout=int(CONNECTION_TIMEOUT_SECONDS),
                row_factory=dict_row,
            )
        except Exception as exc:
            raise DatabaseError(f"cannot connect to PostgreSQL: {exc}") from exc

    @contextmanager
    def session(self) -> Iterator[Any]:
        """Yield a short lived connection; statements autocommit per call."""
        if self.backend == "sqlite":
            connection = sqlite3.connect(
                str(self.sqlite_path),
                timeout=CONNECTION_TIMEOUT_SECONDS,
                isolation_level=None,
            )
            connection.row_factory = sqlite3.Row
            try:
                connection.execute(f"PRAGMA busy_timeout={BUSY_TIMEOUT_MS}")
                connection.execute("PRAGMA journal_mode=WAL")
                connection.execute("PRAGMA foreign_keys=ON")
                connection.execute("PRAGMA synchronous=NORMAL")
                yield connection
            finally:
                connection.close()
            return
        connection = self._connect_postgres()
        try:
            yield connection
        finally:
            connection.close()

    @contextmanager
    def transaction(self) -> Iterator[Any]:
        """Run a write transaction with SQLite's IMMEDIATE lock or psycopg's block."""
        with self.session() as connection:
            if self.backend == "sqlite":
                connection.execute("BEGIN IMMEDIATE")
                try:
                    yield connection
                except BaseException:
                    connection.execute("ROLLBACK")
                    raise
                else:
                    connection.execute("COMMIT")
                return
            with connection.transaction():
                yield connection

    def execute(self, connection: Any, sql: str, params: Sequence[Any] = ()) -> Any:
        """Execute a statement, translating placeholders for PostgreSQL."""
        statement = translate_placeholders(sql) if self.backend == "postgres" else sql
        return connection.execute(statement, tuple(params))

    def executemany(self, connection: Any, sql: str, rows: Sequence[Sequence[Any]]) -> Any:
        """Execute a statement for every parameter tuple."""
        statement = translate_placeholders(sql) if self.backend == "postgres" else sql
        return connection.executemany(statement, [tuple(row) for row in rows])

    def insert_returning_id(self, connection: Any, sql: str, params: Sequence[Any] = ()) -> int:
        """Insert one row and return its generated integer identifier."""
        if self.backend == "sqlite":
            cursor = self.execute(connection, sql, params)
            return int(cursor.lastrowid or 0)
        statement = translate_placeholders(sql).rstrip().rstrip(";")
        cursor = connection.execute(f"{statement} RETURNING id", tuple(params))
        row = cursor.fetchone()
        if row is None:
            raise DatabaseError("insert did not return an identifier")
        return int(row["id"])

    def initialize(self) -> None:
        """Create the schema once per process; safe to call repeatedly."""
        with self._init_lock:
            if self._initialised:
                return
            if self.backend == "sqlite":
                self.sqlite_path.parent.mkdir(parents=True, exist_ok=True)
            try:
                with self.transaction() as connection:
                    for statement in schema_statements(self.backend):
                        self.execute(connection, statement)
                    self.execute(
                        connection,
                        "INSERT INTO schema_meta (key, value) "
                        "SELECT ?, ? WHERE NOT EXISTS (SELECT 1 FROM schema_meta WHERE key = ?)",
                        ("schema_version", str(SCHEMA_VERSION), "schema_version"),
                    )
            except sqlite3.Error as exc:
                raise DatabaseError(f"cannot initialise SQLite schema: {exc}") from exc
            self._initialised = True
            logger.info(
                "database_initialised",
                extra={"context": {"backend": self.backend, "schema_version": SCHEMA_VERSION}},
            )

    def ping(self) -> bool:
        """Return True when a trivial query succeeds."""
        try:
            with self.session() as connection:
                self.execute(connection, "SELECT 1").fetchone()
            return True
        except Exception:
            logger.exception("database_ping_failed")
            return False
