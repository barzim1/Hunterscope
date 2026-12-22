"""Small network helpers shared by the report and the redactor."""

from __future__ import annotations

import ipaddress
from collections.abc import Iterable

IPAddress = ipaddress.IPv4Address | ipaddress.IPv6Address
IPNetwork = ipaddress.IPv4Network | ipaddress.IPv6Network

# Deliberately NOT ipaddress.is_private: that also flags the documentation
# ranges (RFC 5737: 192.0.2/24, 198.51.100/24, 203.0.113/24; RFC 3849: 2001:db8::/32)
# used in sample data and tests as "internal", and its behavior varies across Python versions.
DEFAULT_INTERNAL_NETS = (
    # IPv4: RFC 1122 (unspecified, loopback), RFC 1918 (private),
    # RFC 6598 (shared/CGNAT), RFC 3927 (link-local), RFC 5771 (multicast), RFC 919 (broadcast).
    "0.0.0.0/8",
    "10.0.0.0/8",
    "100.64.0.0/10",
    "127.0.0.0/8",
    "169.254.0.0/16",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "224.0.0.0/4",
    "255.255.255.255/32",
    # IPv6: RFC 4291 (unspecified, loopback, link-local, multicast), RFC 4193 (ULA).
    "::/128",
    "::1/128",
    "fc00::/7",
    "fe80::/10",
    "ff00::/8",
)


def _refang_ip(raw: str) -> str:
    s = raw.strip().replace("[.]", ".").replace("[::]", "::").replace("[:]", ":")
    if s.startswith("[") and s.endswith("]"):
        s = s[1:-1]
    return s


def parse_ip(ip: str) -> IPAddress | None:
    """Parse an IPv4/IPv6 string into a canonical address, or None if invalid.

    Refangs common defanging (`[.]`, `[:]`, `[::]`), strips surrounding brackets
    and IPv6 zone IDs (`%eth0`), interprets zero-padded IPv4 octets as decimal,
    and unwraps IPv4-mapped IPv6 addresses (`::ffff:a.b.c.d`) to IPv4.
    """
    s = _refang_ip(ip)
    if not s:
        return None
    if ":" in s:
        if "%" in s:
            addr_part, _, zone = s.partition("%")
            if not zone or "%" in zone:
                return None
            s = addr_part
    else:
        parts = s.split(".")
        if len(parts) != 4 or not all(p.isascii() and p.isdigit() and len(p) <= 3 for p in parts):
            return None
        nums = [int(p) for p in parts]
        if any(n > 255 for n in nums):
            return None
        s = ".".join(str(n) for n in nums)
    try:
        addr = ipaddress.ip_address(s)
    except ValueError:
        return None
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
        return addr.ipv4_mapped
    return addr


def normalize_ip(ip: str) -> str | None:
    """Return the canonical string representation of an IPv4/IPv6 address, or None."""
    addr = parse_ip(ip)
    return str(addr) if addr is not None else None


def parse_networks(nets: Iterable[str | IPNetwork]) -> tuple[IPNetwork, ...]:
    """Parse CIDR strings (or pass through already parsed network objects)."""
    return tuple(
        n if isinstance(n, (ipaddress.IPv4Network, ipaddress.IPv6Network)) else ipaddress.ip_network(n, strict=False)
        for n in nets
    )


def is_internal(ip: str, nets: Iterable[str | IPNetwork] = DEFAULT_INTERNAL_NETS) -> bool:
    addr = parse_ip(ip)
    if addr is None:
        return False
    for net in nets:
        network = (
            net
            if isinstance(net, (ipaddress.IPv4Network, ipaddress.IPv6Network))
            else ipaddress.ip_network(net, strict=False)
        )
        if addr.version == network.version and addr in network:
            return True
    return False
