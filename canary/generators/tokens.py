"""Signed honeytoken mint, verification, revocation and key rotation.

Token wire format::

    cnry_<8 hex chars>_<26 base32 chars>

where the identifier is four random bytes rendered as hex and the suffix is the
first 128 bits of::

    HMAC-SHA256(signing_key, "<id>|<kind>|<issued_epoch_minute>")

rendered as unpadded RFC 4648 base32. The identifier binds the token to a stored
record that carries the artifact kind and the epoch minute, so verification
recomputes the MAC from the record and compares with hmac.compare_digest. MACs
bind the token to a single key id, which lets the key ring rotate without
invalidating previously planted decoys.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import logging
import re
import secrets
from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime, timedelta

from ..clock import epoch_minutes, parse_iso, to_iso, utc_now
from ..config import Settings
from ..db import Database, is_unique_violation
from ..errors import (
    ExpiredToken,
    InvalidToken,
    KeyringError,
    RevokedToken,
    TokenNotFound,
    TokenValidationError,
    UnknownArtifactKind,
)
from ..keys import KeyInfo, KeyRing
from ..repository import TokenRow, TokenStore

logger = logging.getLogger(__name__)

TOKEN_PREFIX = "cnry"
TOKEN_ID_HEX_CHARS = 8
MAC_BYTES = 16
MAX_TTL_MINUTES = 525600
MAX_LABEL_CHARS = 120
MAX_NOTES_CHARS = 500
MAX_ID_ATTEMPTS = 6
ARTIFACT_KINDS = ("env", "credentials", "pdf", "docx", "sqlite")
TOKEN_RE = re.compile(r"^cnry_([0-9a-f]{8})_([A-Z2-7]{26})$")


@dataclass(frozen=True)
class MintedToken:
    """A freshly minted token and the stored record that backs it."""

    record: TokenRow
    value: str

    @property
    def token_id(self) -> str:
        return self.record.id

    @property
    def kind(self) -> str:
        return self.record.kind


def mac_message(token_id: str, kind: str, issued_minute: int) -> bytes:
    """Return the exact bytes covered by the token MAC."""
    return f"{token_id}|{kind}|{issued_minute}".encode("ascii")


def compute_mac(secret: bytes, token_id: str, kind: str, issued_minute: int) -> bytes:
    """Compute the truncated HMAC-SHA256 signature for a token."""
    digest = hmac.new(secret, mac_message(token_id, kind, issued_minute), hashlib.sha256).digest()
    return digest[:MAC_BYTES]


def encode_mac(mac: bytes) -> str:
    """Render a 128 bit MAC as unpadded base32."""
    return base64.b32encode(mac).decode("ascii").rstrip("=")


def decode_mac(encoded: str) -> bytes:
    """Decode an unpadded base32 MAC, raising InvalidToken on malformed input."""
    padding = "=" * ((8 - len(encoded) % 8) % 8)
    try:
        decoded = base64.b32decode(encoded + padding)
    except (binascii.Error, ValueError) as exc:
        raise InvalidToken("token signature is not decodable") from exc
    if len(decoded) != MAC_BYTES:
        raise InvalidToken("token signature has the wrong length", reason="malformed")
    if encode_mac(decoded) != encoded:
        raise InvalidToken("token signature is not canonical", reason="malformed")
    return decoded


def format_token(token_id: str, mac: bytes) -> str:
    """Combine an identifier and MAC into the wire format."""
    return f"{TOKEN_PREFIX}_{token_id}_{encode_mac(mac)}"


def parse_token(value: str) -> tuple[str, bytes]:
    """Parse a wire token into its identifier and presented MAC."""
    match = TOKEN_RE.match(value.strip())
    if match is None:
        raise InvalidToken("token format is invalid", reason="malformed")
    token_id, encoded = match.groups()
    return token_id, decode_mac(encoded)


class TokenService:
    """High level token lifecycle operations used by the CLI and HTTP API."""

    def __init__(
        self,
        db: Database,
        settings: Settings,
        keyring: KeyRing | None = None,
        clock: Callable[[], datetime] = utc_now,
    ) -> None:
        self._db = db
        self._settings = settings
        self._keyring = keyring or KeyRing(db, settings.key_secret)
        self._store = TokenStore(db)
        self._clock = clock

    @property
    def store(self) -> TokenStore:
        return self._store

    @property
    def keyring(self) -> KeyRing:
        return self._keyring

    def mint(
        self,
        *,
        kind: str,
        label: str,
        ttl_minutes: int | None = None,
        callback_host: str | None = None,
        notes: str = "",
    ) -> MintedToken:
        """Mint and persist a new token, returning its wire value."""
        clean_kind = kind.strip().lower()
        if clean_kind not in ARTIFACT_KINDS:
            raise UnknownArtifactKind(
                f"unsupported artifact kind {kind!r}; expected one of {', '.join(ARTIFACT_KINDS)}"
            )
        clean_label = label.strip()
        if not 1 <= len(clean_label) <= MAX_LABEL_CHARS:
            raise TokenValidationError(f"label must contain 1 to {MAX_LABEL_CHARS} characters")
        ttl = self._settings.token_default_ttl_minutes if ttl_minutes is None else int(ttl_minutes)
        if not 1 <= ttl <= MAX_TTL_MINUTES:
            raise TokenValidationError(f"ttl_minutes must be between 1 and {MAX_TTL_MINUTES}")
        if len(notes) > MAX_NOTES_CHARS:
            raise TokenValidationError(f"notes must be at most {MAX_NOTES_CHARS} characters")
        callback = (callback_host or "").strip()[:200] or None

        issued_at = self._clock()
        issued_minute = epoch_minutes(issued_at)
        created_at = to_iso(issued_at)
        expires_at = to_iso(issued_at + timedelta(minutes=ttl))
        key_id, secret = self._keyring.active()

        for _ in range(MAX_ID_ATTEMPTS):
            token_id = secrets.token_hex(TOKEN_ID_HEX_CHARS // 2)
            mac = compute_mac(secret, token_id, clean_kind, issued_minute)
            record = TokenRow(
                id=token_id,
                key_id=key_id,
                kind=clean_kind,
                label=clean_label,
                issued_minute=issued_minute,
                created_at=created_at,
                expires_at=expires_at,
                revoked_at=None,
                callback_host=callback,
                notes=notes.strip(),
            )
            try:
                self._store.create(record)
            except Exception as exc:
                if is_unique_violation(exc):
                    continue
                raise
            logger.info(
                "token_minted",
                extra={"context": {"token_id": token_id, "kind": clean_kind, "key_id": key_id}},
            )
            return MintedToken(record=record, value=format_token(token_id, mac))
        raise TokenValidationError("could not allocate a unique token identifier")

    def verify(self, value: str, now: datetime | None = None) -> TokenRow:
        """Verify a wire token and return its record or raise a typed error."""
        token_id, presented = parse_token(value)
        record = self._store.get(token_id)
        if record is None:
            raise InvalidToken("token identifier is not registered", token_id=token_id, reason="unknown")
        try:
            secret = self._keyring.get(record.key_id)
        except KeyringError as exc:
            raise InvalidToken(
                "signing key for this token is unavailable",
                token_id=token_id,
                reason="key-unavailable",
            ) from exc
        expected = compute_mac(secret, record.id, record.kind, record.issued_minute)
        if not hmac.compare_digest(expected, presented):
            raise InvalidToken("token signature does not match", token_id=token_id, reason="signature")
        if record.revoked_at is not None:
            raise RevokedToken("token has been revoked", token_id=token_id, reason="revoked")
        moment = now or self._clock()
        if record.expires_at is not None and parse_iso(record.expires_at) <= moment:
            raise ExpiredToken("token has expired", token_id=token_id, reason="expired")
        return record

    def lookup(self, token_id: str) -> TokenRow | None:
        """Return a stored record without verifying any wire token."""
        return self._store.get(token_id)

    def revoke(self, token_id: str, now: datetime | None = None) -> TokenRow:
        """Revoke a token; repeated revocations return the current record."""
        record = self._store.revoke(token_id, to_iso(now or self._clock()))
        if record is None:
            raise TokenNotFound(f"no token with id {token_id!r}", token_id=token_id, reason="unknown")
        logger.info("token_revoked", extra={"context": {"token_id": token_id}})
        return record

    def export_token(self, token_id: str) -> str:
        """Recompute the wire value for a stored token."""
        record = self._store.get(token_id)
        if record is None:
            raise TokenNotFound(f"no token with id {token_id!r}", token_id=token_id, reason="unknown")
        secret = self._keyring.get(record.key_id)
        mac = compute_mac(secret, record.id, record.kind, record.issued_minute)
        return format_token(record.id, mac)

    def list(
        self,
        kind: str | None = None,
        include_revoked: bool = True,
        limit: int = 200,
    ) -> list[TokenRow]:
        """List stored tokens, newest first."""
        if not 1 <= limit <= 1000:
            raise TokenValidationError("limit must be between 1 and 1000")
        return self._store.list(kind=kind, include_revoked=include_revoked, limit=limit)

    def rotate_key(self) -> KeyInfo:
        """Rotate the signing ring; previously minted tokens keep verifying."""
        info = self._keyring.rotate()
        logger.info("signing_key_rotated", extra={"context": {"key_id": info.key_id}})
        return info

    def describe_status(self, record: TokenRow, now: datetime | None = None) -> str:
        """Return active, revoked or expired for a stored token."""
        if record.revoked_at is not None:
            return "revoked"
        moment = now or self._clock()
        if record.expires_at is not None and parse_iso(record.expires_at) <= moment:
            return "expired"
        return "active"
