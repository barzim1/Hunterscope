"""Safe, domain-preserving normalization for user and host identities.

Unlike the legacy `models.user_key()` / `models.host_key()` helpers (which drop
the domain part), `IdentityResolver` keeps domain information, requires explicit
configuration for cross-format or alias equivalence, and refuses to merge
unrecognized or ambiguous inputs. Instances are immutable and hold no global
mutable state.
"""

from __future__ import annotations

import re
from collections.abc import Mapping
from dataclasses import dataclass
from types import MappingProxyType
from typing import Any, Literal

from hunterscope.netutil import parse_ip

IdentityStatus = Literal["resolved", "unqualified", "ambiguous", "invalid", "empty"]
UserFormat = Literal["upn", "downlevel", "sam", "unknown"]
DomainKind = Literal["dns", "netbios"]
HostFormat = Literal["fqdn", "short", "ip", "unknown"]

_HOST_LABEL_RE = re.compile(r"^[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?$")
_FORBIDDEN_USER_CHARS = frozenset("@\\/")
_MAX_DNS_NAME_LEN = 253


def _has_control_or_ws(value: str) -> bool:
    return any(ch.isspace() or ord(ch) < 32 or ord(ch) == 127 for ch in value)


def _normalize_domain(value: str) -> str | None:
    s = value.strip().lower()
    if not s or _has_control_or_ws(s) or "@" in s or "\\" in s or "/" in s:
        return None
    if s.endswith("."):
        s = s[:-1]
    if not s or len(s) > _MAX_DNS_NAME_LEN:
        return None
    if "." in s:
        labels = s.split(".")
        if any(not _HOST_LABEL_RE.match(label) for label in labels):
            return None
        return ".".join(labels)
    if not _HOST_LABEL_RE.match(s):
        return None
    return s


def _normalize_user_part(value: str) -> str | None:
    s = value.strip().lower()
    if not s or _has_control_or_ws(s) or any(ch in _FORBIDDEN_USER_CHARS for ch in s):
        return None
    return s


def _validate_dns_name(value: str) -> list[str] | None:
    if not value or _has_control_or_ws(value):
        return None
    s = value[:-1] if value.endswith(".") else value
    if not s or len(s) > _MAX_DNS_NAME_LEN:
        return None
    labels = s.split(".")
    if any(not _HOST_LABEL_RE.match(label) for label in labels):
        return None
    return labels


def _collapse_aliases(raw_map: Mapping[str, str], label: str) -> dict[str, str]:
    """Validate and flatten an alias map, rejecting conflicts and cycles."""
    direct: dict[str, str] = {}
    for src, dst in raw_map.items():
        if src in direct and direct[src] != dst:
            raise ValueError(f"conflicting {label} alias for '{src}': '{direct[src]}' vs '{dst}'")
        direct[src] = dst

    resolved: dict[str, str] = {}
    for start in direct:
        seen: list[str] = [start]
        seen_set = {start}
        cur = start
        while cur in direct:
            nxt = direct[cur]
            if nxt == cur:
                break
            if nxt in seen_set:
                cycle = " -> ".join([*seen, nxt])
                raise ValueError(f"cyclic {label} alias: {cycle}")
            seen.append(nxt)
            seen_set.add(nxt)
            cur = nxt
        if cur != start:
            resolved[start] = cur
    return resolved


def _freeze_mapping(mapping: Mapping[str, str]) -> Mapping[str, str]:
    return MappingProxyType(dict(mapping))


@dataclass(frozen=True)
class UserIdentity:
    raw: str
    name: str | None
    domain: str | None
    domain_kind: DomainKind | None
    format: UserFormat
    key: str | None
    status: IdentityStatus
    alias_applied: bool = False
    reason: str | None = None

    @property
    def is_qualified(self) -> bool:
        return self.status == "resolved"

    @property
    def canonical(self) -> str | None:
        if self.name is None:
            return None
        if self.domain is None:
            return self.name
        if self.format == "upn":
            return f"{self.name}@{self.domain}"
        return f"{self.domain}\\{self.name}"


@dataclass(frozen=True)
class HostIdentity:
    raw: str
    name: str | None
    domain: str | None
    format: HostFormat
    key: str | None
    status: IdentityStatus
    alias_applied: bool = False
    reason: str | None = None

    @property
    def is_qualified(self) -> bool:
        return self.status == "resolved"

    @property
    def canonical(self) -> str | None:
        if self.name is None:
            return None
        if self.domain is None:
            return self.name
        return f"{self.name}.{self.domain}"


def _build_domain_aliases(raw: Mapping[str, str] | None) -> Mapping[str, str]:
    if not raw:
        return MappingProxyType({})
    normalized: dict[str, str] = {}
    for k, v in raw.items():
        nk = _normalize_domain(k)
        nv = _normalize_domain(v)
        if nk is None or nv is None:
            raise ValueError(f"invalid domain alias entry: {k!r} -> {v!r}")
        if nk in normalized and normalized[nk] != nv:
            raise ValueError(f"conflicting domain alias for '{nk}': '{normalized[nk]}' vs '{nv}'")
        normalized[nk] = nv
    return _freeze_mapping(_collapse_aliases(normalized, "domain"))


def _resolve_domain(domain: str, domain_aliases: Mapping[str, str]) -> tuple[str, DomainKind, bool]:
    canonical = domain_aliases.get(domain, domain)
    kind: DomainKind = "dns" if "." in canonical else "netbios"
    return canonical, kind, canonical != domain


def _parse_user_base(value: str | None, domain_aliases: Mapping[str, str]) -> UserIdentity:
    raw = "" if value is None else value
    s = raw.strip()
    if not s:
        return UserIdentity(raw, None, None, None, "unknown", None, "empty", reason="empty input")
    if _has_control_or_ws(s):
        return UserIdentity(
            raw, None, None, None, "unknown", None, "ambiguous", reason="contains whitespace or control"
        )

    has_at = "@" in s
    has_bs = "\\" in s
    if has_at and has_bs:
        return UserIdentity(raw, None, None, None, "unknown", None, "ambiguous", reason="mixed '@' and '\\'")
    if "/" in s:
        return UserIdentity(raw, None, None, None, "unknown", None, "invalid", reason="contains '/'")

    if has_at:
        if s.count("@") != 1:
            return UserIdentity(raw, None, None, None, "unknown", None, "ambiguous", reason="multiple '@'")
        local_raw, dom_raw = s.split("@", 1)
        name = _normalize_user_part(local_raw)
        dom_norm = _normalize_domain(dom_raw)
        if name is None or dom_norm is None:
            return UserIdentity(raw, None, None, None, "unknown", None, "invalid", reason="malformed UPN")
        domain, kind, aliased = _resolve_domain(dom_norm, domain_aliases)
        key = f"user:upn:{name}@{domain}"
        return UserIdentity(raw, name, domain, kind, "upn", key, "resolved", alias_applied=aliased)

    if has_bs:
        if s.count("\\") != 1:
            return UserIdentity(raw, None, None, None, "unknown", None, "ambiguous", reason="multiple '\\'")
        dom_raw, user_raw = s.split("\\", 1)
        dom_norm = _normalize_domain(dom_raw)
        name = _normalize_user_part(user_raw)
        if name is None or dom_norm is None:
            return UserIdentity(raw, None, None, None, "unknown", None, "invalid", reason="malformed DOMAIN\\user")
        domain, kind, aliased = _resolve_domain(dom_norm, domain_aliases)
        key = f"user:downlevel:{domain}\\{name}"
        return UserIdentity(raw, name, domain, kind, "downlevel", key, "resolved", alias_applied=aliased)

    name = _normalize_user_part(s)
    if name is None:
        return UserIdentity(raw, None, None, None, "unknown", None, "invalid", reason="malformed username")
    return UserIdentity(raw, name, None, None, "sam", f"user:sam:{name}", "unqualified")


def _parse_host_base(value: str | None, domain_aliases: Mapping[str, str]) -> HostIdentity:
    raw = "" if value is None else value
    s = raw.strip()
    if not s:
        return HostIdentity(raw, None, None, "unknown", None, "empty", reason="empty input")
    if _has_control_or_ws(s):
        return HostIdentity(raw, None, None, "unknown", None, "invalid", reason="contains whitespace or control")

    addr = parse_ip(s)
    if addr is not None:
        ip_str = str(addr)
        return HostIdentity(raw, ip_str, None, "ip", f"host:ip:{ip_str}", "resolved")

    if any(ch in s for ch in ("@", "\\", "/", ":")):
        return HostIdentity(raw, None, None, "unknown", None, "invalid", reason="invalid hostname character")

    labels = _validate_dns_name(s.lower())
    if labels is None:
        return HostIdentity(raw, None, None, "unknown", None, "invalid", reason="malformed hostname")

    if len(labels) == 1:
        name = labels[0]
        return HostIdentity(raw, name, None, "short", f"host:short:{name}", "unqualified")

    name = labels[0]
    dom_norm = ".".join(labels[1:])
    domain, _, aliased = _resolve_domain(dom_norm, domain_aliases)
    return HostIdentity(raw, name, domain, "fqdn", f"host:fqdn:{name}.{domain}", "resolved", alias_applied=aliased)


class IdentityResolver:
    """Immutable, domain-preserving resolver for user and host identities."""

    def __init__(
        self,
        *,
        domain_aliases: Mapping[str, str] | None = None,
        user_aliases: Mapping[str, str] | None = None,
        host_aliases: Mapping[str, str] | None = None,
    ) -> None:
        self._domain_aliases = _build_domain_aliases(domain_aliases)

        user_map: dict[str, str] = {}
        user_targets: dict[str, UserIdentity] = {}
        for src_raw, dst_raw in (user_aliases or {}).items():
            src = _parse_user_base(src_raw, self._domain_aliases)
            dst = _parse_user_base(dst_raw, self._domain_aliases)
            if src.key is None or dst.key is None:
                raise ValueError(f"invalid user alias entry: {src_raw!r} -> {dst_raw!r}")
            if not dst.is_qualified:
                raise ValueError(f"user alias target must be qualified: {src_raw!r} -> {dst_raw!r}")
            if src.key in user_map and user_map[src.key] != dst.key:
                raise ValueError(f"conflicting user alias for '{src.key}': '{user_map[src.key]}' vs '{dst.key}'")
            user_map[src.key] = dst.key
            user_targets[dst.key] = dst
        self._user_aliases = _freeze_mapping(_collapse_aliases(user_map, "user"))
        self._user_targets: Mapping[str, UserIdentity] = MappingProxyType(user_targets)

        host_map: dict[str, str] = {}
        host_targets: dict[str, HostIdentity] = {}
        for src_raw, dst_raw in (host_aliases or {}).items():
            src = _parse_host_base(src_raw, self._domain_aliases)
            dst = _parse_host_base(dst_raw, self._domain_aliases)
            if src.key is None or dst.key is None:
                raise ValueError(f"invalid host alias entry: {src_raw!r} -> {dst_raw!r}")
            if not dst.is_qualified:
                raise ValueError(f"host alias target must be qualified: {src_raw!r} -> {dst_raw!r}")
            if src.key in host_map and host_map[src.key] != dst.key:
                raise ValueError(f"conflicting host alias for '{src.key}': '{host_map[src.key]}' vs '{dst.key}'")
            host_map[src.key] = dst.key
            host_targets[dst.key] = dst
        self._host_aliases = _freeze_mapping(_collapse_aliases(host_map, "host"))
        self._host_targets: Mapping[str, HostIdentity] = MappingProxyType(host_targets)

    @classmethod
    def from_config(cls, cfg: Mapping[str, Any] | None = None) -> IdentityResolver:
        data = cfg or {}
        return cls(
            domain_aliases=data.get("domain_aliases"),
            user_aliases=data.get("user_aliases"),
            host_aliases=data.get("host_aliases"),
        )

    @property
    def domain_aliases(self) -> Mapping[str, str]:
        return self._domain_aliases

    @property
    def user_aliases(self) -> Mapping[str, str]:
        return self._user_aliases

    @property
    def host_aliases(self) -> Mapping[str, str]:
        return self._host_aliases

    def resolve_user(self, value: str | None) -> UserIdentity:
        base = _parse_user_base(value, self._domain_aliases)
        if base.key is None:
            return base
        target_key = self._user_aliases.get(base.key)
        if target_key is None:
            return base
        target = self._user_targets[target_key]
        return UserIdentity(
            raw=base.raw,
            name=target.name,
            domain=target.domain,
            domain_kind=target.domain_kind,
            format=target.format,
            key=target.key,
            status=target.status,
            alias_applied=True,
        )

    def resolve_host(self, value: str | None) -> HostIdentity:
        base = _parse_host_base(value, self._domain_aliases)
        if base.key is None:
            return base
        target_key = self._host_aliases.get(base.key)
        if target_key is None:
            return base
        target = self._host_targets[target_key]
        return HostIdentity(
            raw=base.raw,
            name=target.name,
            domain=target.domain,
            format=target.format,
            key=target.key,
            status=target.status,
            alias_applied=True,
        )

    def same_user(self, left: str | None, right: str | None) -> bool:
        a = self.resolve_user(left)
        b = self.resolve_user(right)
        return a.is_qualified and b.is_qualified and a.key is not None and a.key == b.key

    def same_host(self, left: str | None, right: str | None) -> bool:
        a = self.resolve_host(left)
        b = self.resolve_host(right)
        return a.is_qualified and b.is_qualified and a.key is not None and a.key == b.key
