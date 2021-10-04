"""Token minting, MAC verification, revocation, expiry and key rotation."""

from __future__ import annotations

import base64
import hashlib
import hmac
import re
from datetime import timedelta

import pytest

from canary.clock import parse_iso, to_iso, utc_now
from canary.errors import (
    ExpiredToken,
    InvalidToken,
    KeyringError,
    RevokedToken,
    TokenNotFound,
    TokenValidationError,
    UnknownArtifactKind,
)
from canary.generators.tokens import (
    MAC_BYTES,
    TOKEN_RE,
    compute_mac,
    format_token,
    parse_token,
)
from canary.keys import KeyRing
from canary.runtime import CanaryRuntime

MAC_KEY = "independent-test-key-material"


def tamper_payload_character(token: str) -> str:
    head, encoded = token.rsplit("_", 1)
    position = len(encoded) // 2
    replacement = "A" if encoded[position] != "A" else "B"
    return f"{head}_{encoded[:position]}{replacement}{encoded[position + 1:]}"


BASE32_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"


def tamper_padding_character(token: str) -> str:
    position = BASE32_ALPHABET.index(token[-1])
    return token[:-1] + BASE32_ALPHABET[position + 1]


def test_minted_token_matches_wire_format(runtime: CanaryRuntime) -> None:
    minted = runtime.tokens.mint(kind="env", label="billing worker")
    assert TOKEN_RE.match(minted.value)
    token_id, mac = parse_token(minted.value)
    assert token_id == minted.token_id
    assert len(mac) == MAC_BYTES
    assert minted.value.count("_") == 2
    assert minted.record.key_id == "k1"


def test_verify_returns_the_stored_record(runtime: CanaryRuntime) -> None:
    minted = runtime.tokens.mint(kind="pdf", label="vendor statement", notes="finance share")
    record = runtime.tokens.verify(minted.value)
    assert record.id == minted.token_id
    assert record.kind == "pdf"
    assert record.label == "vendor statement"
    assert record.notes == "finance share"
    assert record.expires_at is not None


def test_mac_matches_the_documented_formula(runtime: CanaryRuntime) -> None:
    minted = runtime.tokens.mint(kind="docx", label="contract")
    match = TOKEN_RE.match(minted.value)
    assert match is not None
    token_id, encoded = match.groups()
    record = runtime.token_store.get(token_id)
    assert record is not None
    secret = runtime.keyring.get(record.key_id)
    message = f"{record.id}|{record.kind}|{record.issued_minute}".encode("ascii")
    expected = hmac.new(secret, message, hashlib.sha256).digest()[:MAC_BYTES]
    assert encoded == base64.b32encode(expected).decode("ascii").rstrip("=")
    assert compute_mac(secret, record.id, record.kind, record.issued_minute) == expected


def test_tampered_mac_is_rejected(runtime: CanaryRuntime) -> None:
    minted = runtime.tokens.mint(kind="env", label="tamper target")
    with pytest.raises(InvalidToken) as excinfo:
        runtime.tokens.verify(tamper_payload_character(minted.value))
    assert excinfo.value.reason == "signature"
    assert excinfo.value.token_id == minted.token_id


def test_non_canonical_padding_is_rejected(runtime: CanaryRuntime) -> None:
    minted = runtime.tokens.mint(kind="env", label="padding target")
    tampered = tamper_padding_character(minted.value)
    if tampered == minted.value:
        pytest.fail("padding character was not altered")
    with pytest.raises(InvalidToken) as excinfo:
        runtime.tokens.verify(tampered)
    assert excinfo.value.reason == "malformed"


def test_malformed_token_is_rejected(runtime: CanaryRuntime) -> None:
    with pytest.raises(InvalidToken) as excinfo:
        runtime.tokens.verify("cnry_not-a-token")
    assert excinfo.value.reason == "malformed"
    assert excinfo.value.token_id is None


def test_unknown_identifier_is_rejected(runtime: CanaryRuntime) -> None:
    forged = format_token("deadbeef", b"\x00" * MAC_BYTES)
    with pytest.raises(InvalidToken) as excinfo:
        runtime.tokens.verify(forged)
    assert excinfo.value.reason == "unknown"
    assert excinfo.value.token_id == "deadbeef"


def test_revoked_token_is_rejected(runtime: CanaryRuntime) -> None:
    minted = runtime.tokens.mint(kind="sqlite", label="billing database")
    revoked = runtime.tokens.revoke(minted.token_id)
    assert revoked.revoked_at is not None
    assert runtime.tokens.describe_status(revoked) == "revoked"
    with pytest.raises(RevokedToken) as excinfo:
        runtime.tokens.verify(minted.value)
    assert excinfo.value.reason == "revoked"


def test_revoke_unknown_token_raises(runtime: CanaryRuntime) -> None:
    with pytest.raises(TokenNotFound):
        runtime.tokens.revoke("deadbeef")


def test_expired_token_is_rejected(runtime: CanaryRuntime) -> None:
    minted = runtime.tokens.mint(kind="credentials", label="cloud credentials", ttl_minutes=5)
    expires_at = parse_iso(minted.record.expires_at or "")
    with pytest.raises(ExpiredToken):
        runtime.tokens.verify(minted.value, now=expires_at + timedelta(seconds=1))
    assert runtime.tokens.verify(minted.value, now=expires_at - timedelta(seconds=1)).id == minted.token_id
    assert runtime.tokens.describe_status(minted.record, now=expires_at + timedelta(seconds=1)) == "expired"


def test_key_rotation_keeps_old_tokens_valid(runtime: CanaryRuntime) -> None:
    before = runtime.tokens.mint(kind="env", label="before rotation")
    rotated = runtime.tokens.rotate_key()
    after = runtime.tokens.mint(kind="env", label="after rotation")
    assert rotated.key_id == "k2"
    assert after.record.key_id == "k2"
    assert before.record.key_id == "k1"
    assert runtime.tokens.verify(before.value).id == before.token_id
    assert runtime.tokens.verify(after.value).id == after.token_id
    keys = {info.key_id: info for info in runtime.keyring.list()}
    assert keys["k1"].retired_at is not None
    assert keys["k2"].retired_at is None


def test_identifiers_are_random_not_sequential(runtime: CanaryRuntime) -> None:
    ids = [runtime.tokens.mint(kind="env", label=f"batch {index}").token_id for index in range(60)]
    assert len(set(ids)) == 60
    assert all(re.match(r"[0-9a-f]{8}$", token_id) for token_id in ids)
    assert ids != sorted(ids)
    assert "00000000" not in ids


def test_export_token_recomputes_the_wire_value(runtime: CanaryRuntime) -> None:
    minted = runtime.tokens.mint(kind="pdf", label="export target")
    assert runtime.tokens.export_token(minted.token_id) == minted.value
    with pytest.raises(TokenNotFound):
        runtime.tokens.export_token("deadbeef")


def test_mint_validation_rejects_bad_input(runtime: CanaryRuntime) -> None:
    with pytest.raises(UnknownArtifactKind):
        runtime.tokens.mint(kind="executable", label="nope")
    with pytest.raises(TokenValidationError):
        runtime.tokens.mint(kind="env", label="   ")
    with pytest.raises(TokenValidationError):
        runtime.tokens.mint(kind="env", label="x" * 121)
    with pytest.raises(TokenValidationError):
        runtime.tokens.mint(kind="env", label="zero ttl", ttl_minutes=0)
    with pytest.raises(TokenValidationError):
        runtime.tokens.mint(kind="env", label="long ttl", ttl_minutes=600000)
    with pytest.raises(TokenValidationError):
        runtime.tokens.mint(kind="env", label="notes", notes="x" * 501)


def test_counters_split_by_kind_and_state(runtime: CanaryRuntime) -> None:
    first = runtime.tokens.mint(kind="env", label="one")
    runtime.tokens.mint(kind="pdf", label="two")
    runtime.tokens.revoke(first.token_id)
    counts = runtime.token_store.counts(to_iso(utc_now()))
    assert counts["total"] == 2
    assert counts["revoked"] == 1
    assert counts["active"] == 1
    assert counts["by_kind"] == {"env": 1, "pdf": 1}


def test_sealed_key_material_is_not_readable_in_the_database(tmp_path) -> None:
    from conftest import build_settings

    settings = build_settings(tmp_path, CANARY_KEY_SECRET="sealed-key-material-for-tests")
    runtime = CanaryRuntime.build(settings)
    minted = runtime.tokens.mint(kind="env", label="sealed")
    secret = runtime.keyring.get(minted.record.key_id)
    raw = settings.sqlite_path.read_bytes()
    assert secret not in raw
    assert secret.hex().encode() not in raw
    assert runtime.tokens.verify(minted.value).id == minted.token_id
    unsealed = KeyRing(runtime.db)
    with pytest.raises(KeyringError):
        unsealed.get(minted.record.key_id)


def test_parse_token_rejects_bad_base32() -> None:
    with pytest.raises(InvalidToken):
        parse_token("cnry_5167e154_" + "0" * 26)
    with pytest.raises(InvalidToken):
        parse_token("cnry_5167e154_" + "A" * 25)