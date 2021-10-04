"""Geo buckets, pixel encoding, scoring and fingerprint helpers."""

from __future__ import annotations

import hashlib
import struct
import zlib

import pytest

from canary.scoring import (
    ELEVATED_THRESHOLD,
    HIGH_THRESHOLD,
    LOW_THRESHOLD,
    ThreatInputs,
    threat_level,
    threat_score,
)
from canary.server.fingerprint import (
    fingerprint_hash,
    parse_trusted_networks,
    redact_headers,
    resolve_client_ip,
    reverse_dns,
)
from canary.server.geo import region_for_ip
from canary.server.pixel import GIF_PIXEL, PNG_SIGNATURE, pixel_gif, pixel_png


@pytest.mark.parametrize(
    ("address", "expected"),
    [
        ("8.8.8.8", "AMER"),
        ("80.0.0.1", "EMEA"),
        ("1.1.1.1", "APAC"),
        ("41.1.1.1", "AFRICA"),
        ("200.1.1.1", "LATAM"),
        ("10.0.0.5", "PRIVATE"),
        ("127.0.0.1", "LOOPBACK"),
        ("169.254.10.4", "LINK_LOCAL"),
        ("224.0.0.1", "MULTICAST"),
        ("203.0.113.9", "DOCUMENTATION"),
        ("192.0.2.20", "DOCUMENTATION"),
        ("2001:db8::1", "DOCUMENTATION"),
        ("2606:4700::1111", "IPV6"),
        ("not-an-address", "UNKNOWN"),
    ],
)
def test_region_buckets(address: str, expected: str) -> None:
    assert region_for_ip(address) == expected


def test_png_pixel_is_a_valid_chunk_stream() -> None:
    png = pixel_png()
    assert png.startswith(PNG_SIGNATURE)
    index = len(PNG_SIGNATURE)
    kinds: list[bytes] = []
    while index < len(png):
        length = struct.unpack(">I", png[index : index + 4])[0]
        kind = png[index + 4 : index + 8]
        payload = png[index + 8 : index + 8 + length]
        checksum = struct.unpack(">I", png[index + 8 + length : index + 12 + length])[0]
        assert checksum == zlib.crc32(kind + payload) & 0xFFFFFFFF
        kinds.append(kind)
        index += 12 + length
    assert kinds == [b"IHDR", b"IDAT", b"IEND"]
    width, height = struct.unpack(">II", png[16:24])
    assert (width, height) == (1, 1)


def test_gif_pixel_is_the_canonical_transparent_image() -> None:
    gif = pixel_gif()
    assert gif == GIF_PIXEL
    assert len(gif) == 43
    assert gif.startswith(b"GIF89a")
    assert gif[6:10] == b"\x01\x00\x01\x00"
    assert gif.endswith(b";")


def test_threat_score_is_bounded_and_bucketed() -> None:
    assert threat_score(ThreatInputs(0, 0, 0, 0, 0)) == 0
    assert threat_score(ThreatInputs(100, 100, 100, 100, 100)) == 100
    assert threat_score(ThreatInputs(-3, -3, -3, -3, -3)) == 0
    moderate = threat_score(ThreatInputs(3, 2, 1, 2, 5))
    assert 0 < moderate < 100
    assert threat_level(0) == "low"
    assert threat_level(LOW_THRESHOLD) == "elevated"
    assert threat_level(ELEVATED_THRESHOLD) == "high"
    assert threat_level(HIGH_THRESHOLD) == "critical"


def test_fingerprint_formula_and_salt() -> None:
    assert fingerprint_hash(None, None, None, None) == hashlib.sha256(b"\n\n\n").hexdigest()[:16]
    assert fingerprint_hash("ua", "*/*", "gzip", "en") != fingerprint_hash(
        "ua", "*/*", "gzip", "en", "salt"
    )
    assert len(fingerprint_hash("ua", None, None, None)) == 16


def test_client_ip_resolution_edges() -> None:
    trusted = parse_trusted_networks(["127.0.0.1/32", "10.0.0.0/8"])
    assert resolve_client_ip("127.0.0.1", "8.8.8.8", trusted) == "8.8.8.8"
    assert resolve_client_ip("127.0.0.1", None, trusted) == "127.0.0.1"
    assert resolve_client_ip("203.0.113.5", "8.8.8.8", trusted) == "203.0.113.5"
    assert resolve_client_ip("127.0.0.1", "not-an-ip, 10.1.1.1", trusted) == "127.0.0.1"
    assert resolve_client_ip("127.0.0.1", "10.2.3.4, 127.0.0.1", trusted) == "127.0.0.1"
    assert resolve_client_ip("testclient", "8.8.8.8", trusted) == "testclient"


def test_header_redaction_masks_secrets_and_tokens() -> None:
    redacted = redact_headers(
        [
            ("Authorization", "Bearer hunter2"),
            ("Set-Cookie", "session=abc"),
            ("User-Agent", "probe/1.0"),
            ("X-Leak", "cnry_5167e154_" + "A" * 26),
        ]
    )
    assert redacted["authorization"] == "[redacted]"
    assert redacted["set-cookie"] == "[redacted]"
    assert redacted["user-agent"] == "probe/1.0"
    assert redacted["x-leak"] == "[redacted]"


def test_reverse_dns_handles_success_and_failure() -> None:
    assert (
        reverse_dns("8.8.8.8", 20, resolver=lambda address: ("dns.example", [], [address]))
        == "dns.example"
    )

    def failing(address: str) -> tuple[str, list[str], list[str]]:
        raise OSError("no PTR record")

    assert reverse_dns("8.8.8.8", 20, resolver=failing) is None
    assert reverse_dns("", 20) is None
