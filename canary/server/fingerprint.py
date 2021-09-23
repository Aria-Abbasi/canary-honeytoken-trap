"""Player fingerprinting helpers for captured beacons.

The fingerprint is a salted SHA-256 over the four headers automated tooling
usually sends, truncated to 64 bits and rendered as hex. It correlates repeated
visits from the same client stack without storing the raw header values a second
time. Header capture redacts credentials, cookies and any value that looks like a
canary token so the event log never becomes a secret store.
"""

from __future__ import annotations

import hashlib
import ipaddress
import logging
import socket
import threading
from collections.abc import Callable, Iterable, Sequence
from concurrent.futures import ThreadPoolExecutor
from concurrent.futures import TimeoutError as FutureTimeout

logger = logging.getLogger(__name__)

SENSITIVE_HEADER_NEEDLES = (
    "authorization",
    "cookie",
    "token",
    "secret",
    "api-key",
    "apikey",
    "password",
    "credential",
    "session",
)
MAX_HEADERS = 64
MAX_HEADER_VALUE = 512
RESOLVER_WORKERS = 4
MAX_PENDING_LOOKUPS = 64

_EXECUTOR: ThreadPoolExecutor | None = None
_EXECUTOR_LOCK = threading.Lock()
_RESOLVER_SEMAPHORE = threading.BoundedSemaphore(MAX_PENDING_LOOKUPS)


def parse_trusted_networks(
    values: Sequence[str],
) -> tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, ...]:
    """Parse CIDR strings into network objects."""
    return tuple(ipaddress.ip_network(value.strip(), strict=False) for value in values)


def _as_address(value: str | None) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    if not value:
        return None
    try:
        return ipaddress.ip_address(value.strip())
    except ValueError:
        return None


def is_trusted_address(
    value: str | None,
    networks: Sequence[ipaddress.IPv4Network | ipaddress.IPv6Network],
) -> bool:
    """Return True when the address belongs to a configured trusted proxy."""
    address = _as_address(value)
    if address is None:
        return False
    return any(address in network for network in networks)


def resolve_client_ip(
    peer_ip: str,
    forwarded_for: str | None,
    trusted_networks: Sequence[ipaddress.IPv4Network | ipaddress.IPv6Network],
) -> str:
    """Resolve the client address, honouring X-Forwarded-For only from proxies."""
    if not is_trusted_address(peer_ip, trusted_networks) or not forwarded_for:
        return peer_ip
    hops = [item.strip() for item in forwarded_for.split(",") if item.strip()]
    for hop in reversed(hops):
        address = _as_address(hop)
        if address is None:
            continue
        if any(address in network for network in trusted_networks):
            continue
        return str(address)
    return peer_ip


def fingerprint_hash(
    user_agent: str | None,
    accept: str | None,
    accept_encoding: str | None,
    accept_language: str | None,
    salt: str = "",
) -> str:
    """Hash the four capture headers into a 64 bit hex fingerprint."""
    payload = "\n".join(
        [user_agent or "", accept or "", accept_encoding or "", accept_language or ""]
    )
    if salt:
        payload = f"{salt}\n{payload}"
    return hashlib.sha256(payload.encode("utf-8", "replace")).hexdigest()[:16]


def redact_headers(headers: Iterable[tuple[str, str]]) -> dict[str, str]:
    """Return a header map with credentials, cookies and tokens redacted."""
    redacted: dict[str, str] = {}
    for name, value in headers:
        if len(redacted) >= MAX_HEADERS:
            break
        key = name.strip().lower() or "unnamed"
        text = value.strip()
        if any(needle in key for needle in SENSITIVE_HEADER_NEEDLES) or "cnry_" in text:
            redacted[key] = "[redacted]"
        else:
            redacted[key] = text[:MAX_HEADER_VALUE]
    return redacted


def _get_executor() -> ThreadPoolExecutor:
    global _EXECUTOR
    with _EXECUTOR_LOCK:
        if _EXECUTOR is None:
            _EXECUTOR = ThreadPoolExecutor(
                max_workers=RESOLVER_WORKERS, thread_name_prefix="canary-rdns"
            )
        return _EXECUTOR


def reverse_dns(
    address: str,
    timeout_ms: int,
    resolver: Callable[[str], tuple[str, list[str], list[str]]] | None = None,
) -> str | None:
    """Resolve a PTR record with a hard timeout; every failure returns None."""
    if timeout_ms <= 0 or not address:
        return None
    if not _RESOLVER_SEMAPHORE.acquire(blocking=False):
        logger.warning("reverse_dns_saturated", extra={"context": {"peer_ip": address}})
        return None
    lookup = resolver or socket.gethostbyaddr
    try:
        future = _get_executor().submit(lookup, address)
    except RuntimeError:
        _RESOLVER_SEMAPHORE.release()
        logger.warning("reverse_dns_unavailable", extra={"context": {"peer_ip": address}})
        return None
    future.add_done_callback(lambda _: _RESOLVER_SEMAPHORE.release())
    try:
        result = future.result(timeout=timeout_ms / 1000)
    except FutureTimeout:
        logger.debug("reverse_dns_timeout", extra={"context": {"peer_ip": address}})
        return None
    except Exception:
        logger.debug("reverse_dns_failed", extra={"context": {"peer_ip": address}})
        return None
    if isinstance(result, str):
        return result
    if isinstance(result, tuple) and result and isinstance(result[0], str):
        return result[0]
    return None
