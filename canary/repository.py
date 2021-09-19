"""SQL repositories for tokens, beacon events, alerts and tarpit hits.

All statements use question mark placeholders and are executed through the
Database helper, which translates them for PostgreSQL. Every query is
parameterised; no value is ever interpolated into SQL text.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Any

from .clock import hour_start, to_iso
from .db import Database

TOKEN_COLUMNS = (
    "id, key_id, kind, label, issued_minute, created_at, expires_at, revoked_at, callback_host, notes"
)
EVENT_COLUMNS = (
    "id, token_id, token_kind, received_at, peer_ip, forwarded_for, reverse_dns, method, path, "
    "query_string, user_agent, accept, accept_language, accept_encoding, referer, region, "
    "fingerprint, headers_json, scheme, tls_version, tls_sni, status, suppress_reason"
)


@dataclass(frozen=True)
class TokenRow:
    """One stored honeytoken record."""

    id: str
    key_id: str
    kind: str
    label: str
    issued_minute: int
    created_at: str
    expires_at: str | None
    revoked_at: str | None
    callback_host: str | None
    notes: str


@dataclass(frozen=True)
class EventRow:
    """One captured beacon or tarpit-independent event."""

    id: int | None
    token_id: str | None
    token_kind: str | None
    received_at: str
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
    status: str
    suppress_reason: str | None


@dataclass(frozen=True)
class AlertRow:
    """One alert delivery attempt record."""

    id: int
    event_id: int
    channel: str
    status: str
    attempts: int
    last_error: str | None
    created_at: str
    updated_at: str


def _token_row(row: Any) -> TokenRow:
    return TokenRow(
        id=str(row["id"]),
        key_id=str(row["key_id"]),
        kind=str(row["kind"]),
        label=str(row["label"]),
        issued_minute=int(row["issued_minute"]),
        created_at=str(row["created_at"]),
        expires_at=str(row["expires_at"]) if row["expires_at"] is not None else None,
        revoked_at=str(row["revoked_at"]) if row["revoked_at"] is not None else None,
        callback_host=str(row["callback_host"]) if row["callback_host"] is not None else None,
        notes=str(row["notes"]),
    )


def _event_row(row: Any) -> EventRow:
    return EventRow(
        id=int(row["id"]),
        token_id=str(row["token_id"]) if row["token_id"] is not None else None,
        token_kind=str(row["token_kind"]) if row["token_kind"] is not None else None,
        received_at=str(row["received_at"]),
        peer_ip=str(row["peer_ip"]),
        forwarded_for=str(row["forwarded_for"]) if row["forwarded_for"] is not None else None,
        reverse_dns=str(row["reverse_dns"]) if row["reverse_dns"] is not None else None,
        method=str(row["method"]),
        path=str(row["path"]),
        query_string=str(row["query_string"]) if row["query_string"] is not None else None,
        user_agent=str(row["user_agent"]) if row["user_agent"] is not None else None,
        accept=str(row["accept"]) if row["accept"] is not None else None,
        accept_language=str(row["accept_language"]) if row["accept_language"] is not None else None,
        accept_encoding=str(row["accept_encoding"]) if row["accept_encoding"] is not None else None,
        referer=str(row["referer"]) if row["referer"] is not None else None,
        region=str(row["region"]),
        fingerprint=str(row["fingerprint"]),
        headers_json=str(row["headers_json"]),
        scheme=str(row["scheme"]) if row["scheme"] is not None else None,
        tls_version=str(row["tls_version"]) if row["tls_version"] is not None else None,
        tls_sni=str(row["tls_sni"]) if row["tls_sni"] is not None else None,
        status=str(row["status"]),
        suppress_reason=str(row["suppress_reason"]) if row["suppress_reason"] is not None else None,
    )


def _alert_row(row: Any) -> AlertRow:
    return AlertRow(
        id=int(row["id"]),
        event_id=int(row["event_id"]),
        channel=str(row["channel"]),
        status=str(row["status"]),
        attempts=int(row["attempts"]),
        last_error=str(row["last_error"]) if row["last_error"] is not None else None,
        created_at=str(row["created_at"]),
        updated_at=str(row["updated_at"]),
    )


class TokenStore:
    """Token table access."""

    def __init__(self, db: Database) -> None:
        self._db = db

    def create(self, record: TokenRow) -> None:
        with self._db.session() as connection:
            self._db.execute(
                connection,
                "INSERT INTO tokens (id, key_id, kind, label, issued_minute, created_at, "
                "expires_at, revoked_at, callback_host, notes) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    record.id,
                    record.key_id,
                    record.kind,
                    record.label,
                    record.issued_minute,
                    record.created_at,
                    record.expires_at,
                    record.revoked_at,
                    record.callback_host,
                    record.notes,
                ),
            )

    def get(self, token_id: str) -> TokenRow | None:
        with self._db.session() as connection:
            row = self._db.execute(
                connection, f"SELECT {TOKEN_COLUMNS} FROM tokens WHERE id = ?", (token_id,)
            ).fetchone()
        return _token_row(row) if row is not None else None

    def list(self, kind: str | None = None, include_revoked: bool = True, limit: int = 200) -> list[TokenRow]:
        clauses: list[str] = []
        params: list[Any] = []
        if kind:
            clauses.append("kind = ?")
            params.append(kind)
        if not include_revoked:
            clauses.append("revoked_at IS NULL")
        where = f" WHERE {' AND '.join(clauses)}" if clauses else ""
        params.append(limit)
        with self._db.session() as connection:
            rows = self._db.execute(
                connection,
                f"SELECT {TOKEN_COLUMNS} FROM tokens{where} ORDER BY created_at DESC, id DESC LIMIT ?",
                params,
            ).fetchall()
        return [_token_row(row) for row in rows]

    def revoke(self, token_id: str, revoked_at: str) -> TokenRow | None:
        with self._db.session() as connection:
            self._db.execute(
                connection,
                "UPDATE tokens SET revoked_at = ? WHERE id = ? AND revoked_at IS NULL",
                (revoked_at, token_id),
            )
        return self.get(token_id)

    def counts(self, now_iso: str) -> dict[str, Any]:
        with self._db.session() as connection:
            total = int(
                self._db.execute(connection, "SELECT COUNT(*) AS count FROM tokens").fetchone()["count"]
            )
            revoked = int(
                self._db.execute(
                    connection, "SELECT COUNT(*) AS count FROM tokens WHERE revoked_at IS NOT NULL"
                ).fetchone()["count"]
            )
            expired = int(
                self._db.execute(
                    connection,
                    "SELECT COUNT(*) AS count FROM tokens WHERE revoked_at IS NULL "
                    "AND expires_at IS NOT NULL AND expires_at <= ?",
                    (now_iso,),
                ).fetchone()["count"]
            )
            kind_rows = self._db.execute(
                connection, "SELECT kind, COUNT(*) AS count FROM tokens GROUP BY kind ORDER BY kind"
            ).fetchall()
        by_kind = {str(row["kind"]): int(row["count"]) for row in kind_rows}
        return {
            "total": total,
            "active": total - revoked - expired,
            "revoked": revoked,
            "expired": expired,
            "by_kind": by_kind,
        }


class EventStore:
    """Beacon event table access."""

    def __init__(self, db: Database) -> None:
        self._db = db

    def record(self, event: EventRow) -> int:
        with self._db.session() as connection:
            return self._db.insert_returning_id(
                connection,
                "INSERT INTO events (token_id, token_kind, received_at, peer_ip, forwarded_for, "
                "reverse_dns, method, path, query_string, user_agent, accept, accept_language, "
                "accept_encoding, referer, region, fingerprint, headers_json, scheme, tls_version, "
                "tls_sni, status, suppress_reason) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    event.token_id,
                    event.token_kind,
                    event.received_at,
                    event.peer_ip,
                    event.forwarded_for,
                    event.reverse_dns,
                    event.method,
                    event.path,
                    event.query_string,
                    event.user_agent,
                    event.accept,
                    event.accept_language,
                    event.accept_encoding,
                    event.referer,
                    event.region,
                    event.fingerprint,
                    event.headers_json,
                    event.scheme,
                    event.tls_version,
                    event.tls_sni,
                    event.status,
                    event.suppress_reason,
                ),
            )

    def get(self, event_id: int) -> EventRow | None:
        with self._db.session() as connection:
            row = self._db.execute(
                connection, f"SELECT {EVENT_COLUMNS} FROM events WHERE id = ?", (event_id,)
            ).fetchone()
        return _event_row(row) if row is not None else None

    def list(self, limit: int = 50, offset: int = 0, status: str | None = None) -> list[EventRow]:
        params: list[Any] = []
        where = ""
        if status:
            where = " WHERE status = ?"
            params.append(status)
        params.extend([limit, offset])
        with self._db.session() as connection:
            rows = self._db.execute(
                connection,
                f"SELECT {EVENT_COLUMNS} FROM events{where} ORDER BY id DESC LIMIT ? OFFSET ?",
                params,
            ).fetchall()
        return [_event_row(row) for row in rows]

    def totals(self, since_iso: str) -> dict[str, int]:
        with self._db.session() as connection:
            total = int(
                self._db.execute(connection, "SELECT COUNT(*) AS count FROM events").fetchone()["count"]
            )
            active = int(
                self._db.execute(
                    connection, "SELECT COUNT(*) AS count FROM events WHERE status = 'active'"
                ).fetchone()["count"]
            )
            suppressed = int(
                self._db.execute(
                    connection, "SELECT COUNT(*) AS count FROM events WHERE status = 'suppressed'"
                ).fetchone()["count"]
            )
            recent = int(
                self._db.execute(
                    connection,
                    "SELECT COUNT(*) AS count FROM events WHERE status = 'active' AND received_at >= ?",
                    (since_iso,),
                ).fetchone()["count"]
            )
        return {"total": total, "active": active, "suppressed": suppressed, "last_24h": recent}

    def status_counts(self) -> dict[str, int]:
        with self._db.session() as connection:
            rows = self._db.execute(
                connection, "SELECT status, COUNT(*) AS count FROM events GROUP BY status"
            ).fetchall()
        return {str(row["status"]): int(row["count"]) for row in rows}

    def distinct_active_tokens(self) -> int:
        with self._db.session() as connection:
            value = self._db.execute(
                connection,
                "SELECT COUNT(DISTINCT token_id) AS count FROM events "
                "WHERE status = 'active' AND token_id IS NOT NULL",
            ).fetchone()["count"]
        return int(value)

    def distinct_fingerprints(self) -> int:
        with self._db.session() as connection:
            value = self._db.execute(
                connection,
                "SELECT COUNT(DISTINCT fingerprint) AS count FROM events WHERE status = 'active'",
            ).fetchone()["count"]
        return int(value)

    def top_fingerprints(self, limit: int = 5) -> list[dict[str, Any]]:
        with self._db.session() as connection:
            rows = self._db.execute(
                connection,
                "SELECT fingerprint, COUNT(*) AS hits, MAX(received_at) AS last_seen "
                "FROM events WHERE status = 'active' GROUP BY fingerprint "
                "ORDER BY hits DESC, last_seen DESC LIMIT ?",
                (limit,),
            ).fetchall()
            result: list[dict[str, Any]] = []
            for row in rows:
                agent = self._db.execute(
                    connection,
                    "SELECT user_agent FROM events WHERE fingerprint = ? AND status = 'active' "
                    "ORDER BY received_at DESC, id DESC LIMIT 1",
                    (str(row["fingerprint"]),),
                ).fetchone()
                result.append(
                    {
                        "fingerprint": str(row["fingerprint"]),
                        "count": int(row["hits"]),
                        "last_seen": str(row["last_seen"]),
                        "user_agent": str(agent["user_agent"]) if agent and agent["user_agent"] else "",
                    }
                )
        return result

    def top_regions(self, limit: int = 5) -> list[dict[str, Any]]:
        with self._db.session() as connection:
            rows = self._db.execute(
                connection,
                "SELECT region, COUNT(*) AS hits FROM events WHERE status = 'active' "
                "GROUP BY region ORDER BY hits DESC, region LIMIT ?",
                (limit,),
            ).fetchall()
        return [{"region": str(row["region"]), "count": int(row["hits"])} for row in rows]

    def hourly_counts(self, now: datetime, hours: int = 24) -> list[dict[str, Any]]:
        """Return oldest-first hourly buckets for active events."""
        start = hour_start(now) - timedelta(hours=hours - 1)
        with self._db.session() as connection:
            rows = self._db.execute(
                connection,
                "SELECT substr(received_at, 1, 13) AS hour, COUNT(*) AS count FROM events "
                "WHERE status = 'active' AND received_at >= ? GROUP BY hour",
                (to_iso(start),),
            ).fetchall()
        counts = {str(row["hour"]): int(row["count"]) for row in rows}
        buckets: list[dict[str, Any]] = []
        for offset in range(hours):
            moment = start + timedelta(hours=offset)
            key = moment.strftime("%Y-%m-%dT%H")
            buckets.append({"hour_start": to_iso(moment), "count": counts.get(key, 0)})
        return buckets


class AlertStore:
    """Alert delivery table access."""

    def __init__(self, db: Database) -> None:
        self._db = db

    def create(self, event_id: int, channel: str, now: str) -> int:
        with self._db.session() as connection:
            return self._db.insert_returning_id(
                connection,
                "INSERT INTO alerts (event_id, channel, status, attempts, last_error, created_at, "
                "updated_at) VALUES (?, ?, 'pending', 0, NULL, ?, ?)",
                (event_id, channel, now, now),
            )

    def mark_sent(self, alert_id: int, attempts: int, now: str) -> None:
        with self._db.session() as connection:
            self._db.execute(
                connection,
                "UPDATE alerts SET status = 'sent', attempts = ?, last_error = NULL, updated_at = ? "
                "WHERE id = ?",
                (attempts, now, alert_id),
            )

    def mark_failed(self, alert_id: int, attempts: int, error: str, now: str) -> None:
        with self._db.session() as connection:
            self._db.execute(
                connection,
                "UPDATE alerts SET status = 'failed', attempts = ?, last_error = ?, updated_at = ? "
                "WHERE id = ?",
                (attempts, error[:500], now, alert_id),
            )

    def list(self, limit: int = 50) -> list[AlertRow]:
        with self._db.session() as connection:
            rows = self._db.execute(
                connection,
                "SELECT id, event_id, channel, status, attempts, last_error, created_at, updated_at "
                "FROM alerts ORDER BY id DESC LIMIT ?",
                (limit,),
            ).fetchall()
        return [_alert_row(row) for row in rows]

    def status_counts(self) -> dict[str, int]:
        with self._db.session() as connection:
            rows = self._db.execute(
                connection, "SELECT status, COUNT(*) AS count FROM alerts GROUP BY status"
            ).fetchall()
        return {str(row["status"]): int(row["count"]) for row in rows}


class TarpitStore:
    """Tarpit hit table access."""

    def __init__(self, db: Database) -> None:
        self._db = db

    def record(
        self,
        *,
        peer_ip: str,
        endpoint: str,
        step: int,
        delay_ms: int,
        user_agent: str | None,
        received_at: str,
    ) -> int:
        with self._db.session() as connection:
            return self._db.insert_returning_id(
                connection,
                "INSERT INTO tarpit_hits (peer_ip, endpoint, step, delay_ms, user_agent, received_at) "
                "VALUES (?, ?, ?, ?, ?, ?)",
                (peer_ip, endpoint, step, delay_ms, user_agent, received_at),
            )

    def summary(self) -> dict[str, Any]:
        with self._db.session() as connection:
            hits = int(
                self._db.execute(connection, "SELECT COUNT(*) AS count FROM tarpit_hits").fetchone()["count"]
            )
            unique_ips = int(
                self._db.execute(
                    connection, "SELECT COUNT(DISTINCT peer_ip) AS count FROM tarpit_hits"
                ).fetchone()["count"]
            )
            rows = self._db.execute(
                connection,
                "SELECT endpoint, COUNT(*) AS hits FROM tarpit_hits GROUP BY endpoint "
                "ORDER BY hits DESC, endpoint LIMIT 5",
            ).fetchall()
            last = self._db.execute(
                connection, "SELECT MAX(received_at) AS last_hit FROM tarpit_hits"
            ).fetchone()["last_hit"]
        return {
            "hits": hits,
            "unique_ips": unique_ips,
            "top_endpoints": [{"endpoint": str(row["endpoint"]), "hits": int(row["hits"])} for row in rows],
            "last_hit_at": str(last) if last is not None else None,
        }
