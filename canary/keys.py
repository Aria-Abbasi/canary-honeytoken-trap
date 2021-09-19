"""Signing key ring with rotation and optional at-rest sealing.

Each signing key is 32 random bytes stored in the keys table under a monotonic
identifier (k1, k2, ...). Tokens record the identifier of the key that signed
them, so rotating the ring never invalidates previously planted decoys: the old
key stays readable while new mints use the newest active key. When
CANARY_KEY_SECRET is configured each key is wrapped with Fernet before it is
written, so a leaked database file alone cannot be used to forge tokens.
"""

from __future__ import annotations

import base64
import hashlib
import logging
import secrets
from dataclasses import dataclass

from cryptography.fernet import Fernet, InvalidToken

from .clock import to_iso, utc_now
from .db import Database, is_unique_violation
from .errors import KeyringError

logger = logging.getLogger(__name__)

KEY_BYTES = 32
SEAL_PREFIX = b"fernet:v1:"
MAX_KEY_ATTEMPTS = 5


@dataclass(frozen=True)
class KeyInfo:
    """Public metadata about one signing key."""

    key_id: str
    created_at: str
    retired_at: str | None


def _key_number(key_id: str) -> int:
    if not key_id.startswith("k"):
        return -1
    try:
        return int(key_id[1:])
    except ValueError:
        return -1


def _build_fernet(secret: str) -> Fernet:
    digest = hashlib.sha256(f"canary-keyring-v1:{secret}".encode()).digest()
    return Fernet(base64.urlsafe_b64encode(digest))


class KeyRing:
    """Create, rotate and unseal the HMAC signing keys."""

    def __init__(self, db: Database, sealing_secret: str | None = None) -> None:
        self._db = db
        self._fernet = _build_fernet(sealing_secret) if sealing_secret else None

    def active(self) -> tuple[str, bytes]:
        """Return the newest active key, creating k1 when the ring is empty."""
        rows = self._load()
        active = [row for row in rows if row["retired_at"] is None]
        if active:
            row = max(active, key=lambda item: _key_number(str(item["key_id"])))
            return str(row["key_id"]), self._unseal(bytes(row["secret"]))
        return self._create_key(retire_active=False)

    def rotate(self) -> KeyInfo:
        """Retire the active key and create the next one in the ring."""
        key_id, _ = self._create_key(retire_active=True)
        row = self._get_row(key_id)
        if row is None:
            raise KeyringError(f"rotated key {key_id} disappeared from the key ring")
        return KeyInfo(
            key_id=str(row["key_id"]),
            created_at=str(row["created_at"]),
            retired_at=str(row["retired_at"]) if row["retired_at"] is not None else None,
        )

    def get(self, key_id: str) -> bytes:
        """Return the unsealed secret for a key identifier."""
        row = self._get_row(key_id)
        if row is None:
            raise KeyringError(f"unknown signing key {key_id!r}")
        return self._unseal(bytes(row["secret"]))

    def list(self) -> list[KeyInfo]:
        """Return key metadata ordered by key number."""
        rows = sorted(self._load(), key=lambda item: _key_number(str(item["key_id"])))
        return [
            KeyInfo(
                key_id=str(row["key_id"]),
                created_at=str(row["created_at"]),
                retired_at=str(row["retired_at"]) if row["retired_at"] is not None else None,
            )
            for row in rows
        ]

    def _load(self) -> list[dict[str, object]]:
        with self._db.session() as connection:
            cursor = self._db.execute(
                connection,
                "SELECT key_id, secret, created_at, retired_at FROM keys",
            )
            return [dict(row) for row in cursor.fetchall()]

    def _get_row(self, key_id: str) -> dict[str, object] | None:
        with self._db.session() as connection:
            row = self._db.execute(
                connection,
                "SELECT key_id, secret, created_at, retired_at FROM keys WHERE key_id = ?",
                (key_id,),
            ).fetchone()
        return dict(row) if row is not None else None

    def _create_key(self, *, retire_active: bool) -> tuple[str, bytes]:
        last_error: BaseException | None = None
        for _ in range(MAX_KEY_ATTEMPTS):
            try:
                with self._db.transaction() as connection:
                    existing = self._db.execute(connection, "SELECT key_id FROM keys").fetchall()
                    numbers = [_key_number(str(row["key_id"])) for row in existing]
                    next_number = max(numbers, default=0) + 1
                    key_id = f"k{next_number}"
                    secret = secrets.token_bytes(KEY_BYTES)
                    now = to_iso(utc_now())
                    if retire_active:
                        self._db.execute(
                            connection,
                            "UPDATE keys SET retired_at = ? WHERE retired_at IS NULL",
                            (now,),
                        )
                    self._db.execute(
                        connection,
                        "INSERT INTO keys (key_id, secret, created_at) VALUES (?, ?, ?)",
                        (key_id, self._seal(secret), now),
                    )
                logger.info(
                    "signing_key_created",
                    extra={"context": {"key_id": key_id, "rotated": retire_active}},
                )
                return key_id, secret
            except Exception as exc:
                if not is_unique_violation(exc):
                    raise
                last_error = exc
        raise KeyringError("could not allocate a signing key after repeated collisions") from last_error

    def _seal(self, secret: bytes) -> bytes:
        if self._fernet is None:
            return secret
        return SEAL_PREFIX + self._fernet.encrypt(secret)

    def _unseal(self, blob: bytes) -> bytes:
        if self._fernet is None:
            if blob.startswith(SEAL_PREFIX):
                raise KeyringError(
                    "signing key is sealed but CANARY_KEY_SECRET is not set; restore the secret"
                )
            return blob
        if not blob.startswith(SEAL_PREFIX):
            raise KeyringError(
                "signing key is stored unsealed while CANARY_KEY_SECRET is set; "
                "remove the secret or rotate the key ring"
            )
        try:
            return self._fernet.decrypt(blob[len(SEAL_PREFIX) :])
        except InvalidToken as exc:
            raise KeyringError("cannot unseal signing key: CANARY_KEY_SECRET does not match") from exc
