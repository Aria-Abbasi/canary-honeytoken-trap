"""Coarse offline region labels for peer addresses.

The platform never calls a geolocation service. Instead the first IPv4 octet is
mapped to the regional internet registry that allocated it (APNIC, RIPE NCC,
ARIN, AFRINIC, LACNIC) and reported as a bucket such as APAC or EMEA. This is a
routing allocation map, not a location database: a proxy in EMEA can front a
client anywhere. The labels exist to group beacon traffic, not to identify
people, and the README documents that limitation.
"""

from __future__ import annotations

import ipaddress

_REGION_BY_OCTET: dict[int, str] = {}


def _register(region: str, octets: tuple[int, ...]) -> None:
    for octet in octets:
        _REGION_BY_OCTET[octet] = region


_register(
    "APAC",
    (
        1, 14, 27, 36, 39, 42, 43, 49, 58, 59, 60, 61, 101, 103, 106, 110, 111, 112, 113,
        114, 115, 116, 117, 118, 119, 120, 121, 122, 123, 124, 125, 126, 133, 150, 153,
        163, 171, 175, 180, 182, 183, 202, 203, 210, 211, 218, 219, 220, 221, 222, 223,
    ),
)
_register(
    "EMEA",
    (
        2, 5, 25, 31, 37, 46, 51, 62, 77, 78, 79, 80, 81, 82, 83, 84, 85, 86, 87, 88, 89,
        90, 91, 92, 93, 94, 95, 109, 145, 151, 176, 178, 185, 188, 193, 194, 195, 212, 213, 217,
    ),
)
_register(
    "AMER",
    (
        3, 4, 6, 7, 8, 9, 11, 12, 13, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 26, 28, 29,
        30, 32, 33, 34, 35, 38, 40, 44, 45, 47, 48, 50, 52, 54, 55, 56, 63, 64, 65, 66,
        67, 68, 69, 70, 71, 72, 73, 74, 75, 76, 96, 97, 98, 99, 100, 104, 107, 108, 128,
        129, 130, 131, 132, 134, 135, 136, 137, 138, 139, 140, 142, 143, 144, 146, 147,
        148, 149, 152, 155, 156, 157, 158, 159, 160, 161, 162, 164, 165, 166, 167, 168,
        169, 170, 172, 173, 174, 184, 192, 198, 199, 204, 205, 206, 207, 208, 209, 214, 215, 216,
    ),
)
_register("AFRICA", (41, 102, 105, 154, 196, 197))
_register("LATAM", (177, 179, 181, 186, 187, 189, 190, 191, 200, 201))

_DOCUMENTATION_NETWORKS = tuple(
    ipaddress.ip_network(value)
    for value in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24", "2001:db8::/32")
)


def region_for_ip(value: str) -> str:
    """Return a coarse region bucket for an IP address string."""
    try:
        address = ipaddress.ip_address(value.strip())
    except ValueError:
        return "UNKNOWN"
    if any(address in network for network in _DOCUMENTATION_NETWORKS):
        return "DOCUMENTATION"
    if address.is_loopback:
        return "LOOPBACK"
    if address.is_link_local:
        return "LINK_LOCAL"
    if address.is_multicast:
        return "MULTICAST"
    if address.is_reserved:
        return "RESERVED"
    if address.is_private:
        return "PRIVATE"
    if isinstance(address, ipaddress.IPv6Address):
        return "IPV6"
    first_octet = int(str(address).split(".")[0])
    return _REGION_BY_OCTET.get(first_octet, "UNKNOWN")
