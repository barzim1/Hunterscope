"""Build a Dossier for one user or host from a pool of normalized events."""

from __future__ import annotations

import re
from collections import Counter
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Any

from hunterscope.detect import run_detections
from hunterscope.identity import IdentityResolver
from hunterscope.models import Event, Finding, user_key
from hunterscope.netutil import is_internal
from hunterscope.score import Score, compute_score
from hunterscope.sigma import RuleSet

_RANGE_RE = re.compile(r"^(\d+)([mhdw])$")
_UNITS = {"m": "minutes", "h": "hours", "d": "days", "w": "weeks"}


def parse_timerange(value: str) -> timedelta:
    m = _RANGE_RE.match(value.strip().lower())
    if not m:
        raise ValueError(f"invalid timerange '{value}' (use e.g. 90m, 24h, 7d, 2w)")
    return timedelta(**{_UNITS[m.group(2)]: int(m.group(1))})


@dataclass
class RelatedAccount:
    """Another account seen authenticating from an IP the target used (or, in IP mode, every account from it)."""

    user: str
    ip: str
    failures: int
    successes: int
    first: datetime
    last: datetime


UNCONFIRMED_SUFFIX = " [unconfirmed identity]"


class AmbiguousIdentityError(LookupError):
    """A short name that could mean several qualified identities: the analyst has to choose."""


def strip_unconfirmed(target: str) -> str:
    return target.removesuffix(UNCONFIRMED_SUFFIX)


def _account_key(resolver: IdentityResolver, user: str) -> str:
    """Grouping key that keeps domains apart; unparseable names only ever match their own exact text."""
    return resolver.resolve_user(user).key or f"raw:{user.strip().lower()}"


@dataclass(frozen=True)
class Selection:
    events: list[Event]
    identity_key: str | None = None  # canonical resolver key; None unless the identity is confirmed
    confirmed: bool | None = None  # None for an IP pivot, which names no identity
    matched: tuple[str, ...] = ()  # the raw user/host spellings that were selected
    notes: tuple[str, ...] = ()  # what was deliberately left out


def select_events(
    events: list[Event], kind: str, target: str, resolver: IdentityResolver, unconfirmed: bool = False
) -> Selection:
    """Events of one IP, or of one user/host identity.

    A short name selects a qualified identity only if exactly one in the input carries that name. Events recorded
    with the bare name are never added to a qualified identity without an explicit alias; they are shown on their
    own, marked unconfirmed, when nothing qualified matches or when `unconfirmed` asks for them.
    """
    if kind == "ip":
        if unconfirmed:
            raise ValueError("'unconfirmed' applies to a user or a host, not to an IP address")
        wanted_ip = target.strip()
        return Selection([e for e in events if e.ip == wanted_ip])

    attr, resolve = ("user", resolver.resolve_user) if kind == "user" else ("host", resolver.resolve_host)
    plain = IdentityResolver(domain_aliases=resolver.domain_aliases)
    resolve_plain = plain.resolve_user if kind == "user" else plain.resolve_host
    ids = {value: resolve(value) for e in events if (value := getattr(e, attr))}
    wanted = resolve(target)
    key: str | None = None

    if wanted.key is None:  # e.g. "NT AUTHORITY\\SYSTEM": not a parseable identity, so exact text only
        literal = target.strip().lower()
        matched = {v for v in ids if v.strip().lower() == literal}
    elif wanted.is_qualified:
        if unconfirmed:
            raise ValueError(f"'unconfirmed' needs a short name, not the qualified {kind} '{target}'")
        key = wanted.key
        matched = {v for v, i in ids.items() if i.key == key}
    else:
        # also by the name as logged, so that an alias to a differently named account is still found
        candidates = {
            i.key: i for v, i in ids.items() if i.is_qualified and wanted.name in (i.name, resolve_plain(v).name)
        }
        bare = {v for v, i in ids.items() if i.key == wanted.key}
        if unconfirmed or not candidates:
            matched = bare
        elif len(candidates) > 1:
            names = ", ".join(sorted(str(i.canonical) for i in candidates.values()))
            hint = " Events logged with the bare name only can be viewed with --unconfirmed." if bare else ""
            raise AmbiguousIdentityError(
                f"'{target}' matches several {kind} identities: {names}. Give one of them in full, or, if they are "
                f"the same {kind}, link them in --config under identity.{kind}_aliases.{hint}"
            )
        else:
            [key] = candidates
            matched = {v for v, i in ids.items() if i.key == key}

    selected = [e for e in events if getattr(e, attr) in matched]
    short = wanted.name
    left_out: Counter[str] = Counter()
    for e in events:
        value = getattr(e, attr)
        if value and value not in matched and short and short in (ids[value].name, resolve_plain(value).name):
            ident = ids[value]
            left_out[str(ident.canonical) if ident.is_qualified else f"the bare name '{ident.name}'"] += 1
    notes = tuple(
        f"not included: {n} event(s) logged as {label}, not confirmed to be the same {kind}"
        for label, n in sorted(left_out.items())
    )
    return Selection(selected, key, key is not None, tuple(sorted(matched)), notes)


def related_accounts(
    pool: list[Event], resolver: IdentityResolver, skip_key: str | None = None
) -> list[RelatedAccount]:
    rows: dict[tuple[str, str], RelatedAccount] = {}
    for e in pool:
        if e.source not in {"entra", "windows"} or e.action not in {"signin", "logon"} or not e.ip or not e.user:
            continue
        account = _account_key(resolver, e.user)
        if account == skip_key:
            continue
        key = (account, e.ip)
        row = rows.get(key)
        if row is None:
            row = rows[key] = RelatedAccount(e.user, e.ip, 0, 0, e.ts, e.ts)
        row.failures += e.outcome == "failure"
        row.successes += e.outcome == "success"
        row.first, row.last = min(row.first, e.ts), max(row.last, e.ts)
    return sorted(rows.values(), key=lambda r: (-r.failures, -r.successes, r.user))


@dataclass
class Dossier:
    kind: str
    target: str
    since: datetime
    until: datetime
    events: list[Event]
    findings: list[Finding]
    score: Score
    sources: Counter[str]
    skipped: int = 0
    related: list[RelatedAccount] = field(default_factory=list)
    generated: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    identity_key: str | None = None  # canonical IdentityResolver key of a confirmed user/host (for the case store)
    identity_confirmed: bool | None = None  # None for IP pivots
    matched: tuple[str, ...] = ()
    notes: tuple[str, ...] = ()

    @property
    def flagged_ids(self) -> set[int]:
        return {id(e) for f in self.findings for e in f.evidence}

    def iocs(self) -> dict[str, list[str]]:
        out: dict[str, set[str]] = {}
        for f in self.findings:
            for kind, value in f.iocs:
                if kind == "ip" and is_internal(value):
                    continue
                out.setdefault(kind, set()).add(value)
        return {k: sorted(v) for k, v in sorted(out.items())}

    def to_dict(self) -> dict[str, Any]:
        return {
            "kind": self.kind,
            "target": self.target,
            "identity_confirmed": self.identity_confirmed,
            "since": self.since.isoformat(),
            "until": self.until.isoformat(),
            "generated": self.generated.isoformat(),
            "events_analysed": len(self.events),
            "sources": dict(self.sources),
            "score": {
                "total": self.score.total,
                "level": self.score.level,
                "bonus": self.score.bonus,
                "bonus_reason": self.score.bonus_reason,
                "contributions": [vars(c) for c in self.score.contributions],
            },
            "findings": [
                {
                    "rule_id": f.rule_id,
                    "title": f.title,
                    "severity": f.severity,
                    "tactic": f.tactic,
                    "mitre": f.mitre,
                    "time": f.ts.isoformat(),
                    "description": f.description,
                    "evidence_events": len(f.evidence),
                }
                for f in self.findings
            ],
            "iocs": self.iocs(),
            "related_accounts": [
                {"user": r.user, "ip": r.ip, "failures": r.failures, "successes": r.successes,
                 "first": r.first.isoformat(), "last": r.last.isoformat()}
                for r in self.related
            ],
        }


def build_dossier(
    events: list[Event],
    kind: str,
    target: str,
    timerange: timedelta,
    cfg: dict[str, Any],
    anchor: datetime | None = None,
    skipped: int = 0,
    sigma: RuleSet | None = None,
    unconfirmed: bool = False,
) -> Dossier:
    """`anchor` is the window end; default = latest event for the target (offline data)."""
    resolver = IdentityResolver.from_config(cfg.get("identity"))
    selection = select_events(events, kind, target, resolver, unconfirmed)
    mine = selection.events
    if not mine:
        detail = "".join(f"; {note}" for note in selection.notes)
        raise LookupError(f"no events found for {kind} '{target}'{detail}")
    until = anchor or max(e.ts for e in mine)
    since = until - timerange
    windowed = sorted((e for e in mine if since <= e.ts <= until), key=lambda e: e.ts)

    # Other accounts that touched the same IPs in the window: needed to see a spray, which no single account shows.
    own = {id(e) for e in windowed}
    ips = {e.ip for e in windowed if e.ip}
    context = [e for e in events if e.ip in ips and since <= e.ts <= until and id(e) not in own]
    skip = None
    if kind == "user" and selection.matched:
        skip = _account_key(resolver, selection.matched[0])  # every matched spelling resolves to this one key
    related = related_accounts([*windowed, *context], resolver, skip_key=skip)

    # The same accounts' earlier sign-ins: the baseline for "new for this user" rules (not shown in the timeline).
    history: list[Event] = []
    notes = list(selection.notes)
    if kind in {"user", "ip"}:
        # The rules still group by short name, so a baseline is only safe where that name means one identity.
        by_name: dict[str, set[str]] = {}
        for e in windowed:
            if e.user:
                by_name.setdefault(user_key(e.user), set()).add(_account_key(resolver, e.user))
        mixed = sorted(name for name, keys in by_name.items() if name and len(keys) > 1)
        if mixed:
            notes.append(f"several identities share the short name(s) {', '.join(mixed)}: no first-seen baseline "
                         "for them, and rules that group by short name may combine their events")
        users = {
            resolver.resolve_user(e.user).key
            for e in windowed
            if e.user and user_key(e.user) not in mixed and resolver.resolve_user(e.user).is_qualified
        }
        lookback = timedelta(days=cfg["rules"].get("new_sign_in_properties", {}).get("lookback_days", 30))
        history = [e for e in events if e.source == "entra" and e.user
                   and resolver.resolve_user(e.user).key in users and since - lookback <= e.ts < since]

    findings = run_detections(windowed, cfg, context=context, sigma=sigma, history=history)
    return Dossier(
        kind=kind,
        target=target + UNCONFIRMED_SUFFIX if selection.confirmed is False else target,
        since=since,
        until=until,
        events=windowed,
        findings=findings,
        score=compute_score(findings, cfg),
        sources=Counter(e.source for e in windowed),
        skipped=skipped,
        related=related,
        identity_key=selection.identity_key,
        identity_confirmed=selection.confirmed,
        matched=selection.matched,
        notes=tuple(notes),
    )
