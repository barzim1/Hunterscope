from __future__ import annotations

from typing import Any

from hunterscope.detect.rules import BASELINE_RULES, CROSS_RULES, META_RULES, RULES
from hunterscope.detect.sigma_rules import sigma_findings
from hunterscope.identity import IdentityResolver
from hunterscope.models import Event, Finding
from hunterscope.sigma import RuleSet


def run_detections(
    events: list[Event],
    cfg: dict[str, Any],
    context: list[Event] | None = None,
    sigma: RuleSet | None = None,
    history: list[Event] | None = None,
    resolver: IdentityResolver | None = None,
) -> list[Finding]:
    """Run every enabled rule over time-ordered events, then meta rules that correlate their findings.

    `context` holds other accounts' events that share an IP with the target. Only cross-entity rules read it,
    so every per-user rule keeps judging the target's own events alone. `history` holds the same accounts' earlier
    events (before the window); only baseline rules read it. `resolver` may be supplied explicitly; otherwise it is
    built from `cfg.get("identity")` with no global mutable state."""
    active_resolver = resolver if resolver is not None else IdentityResolver.from_config(cfg.get("identity"))
    ordered = sorted(events, key=lambda e: e.ts)
    shared = sorted(context or [], key=lambda e: e.ts)
    findings: list[Finding] = []
    for rule_id, fn in RULES.items():
        rule_cfg = cfg["rules"].get(rule_id)
        if not rule_cfg or not rule_cfg.get("enabled", True):
            continue
        findings.extend(fn(ordered, rule_cfg, rule_id, active_resolver))
    if sigma is not None:
        findings.extend(sigma_findings(ordered, sigma, cfg["sigma"], resolver=active_resolver))
    for rule_id, baseline in BASELINE_RULES.items():
        rule_cfg = cfg["rules"].get(rule_id)
        if rule_cfg and rule_cfg.get("enabled", True):
            findings.extend(baseline(ordered, history or [], rule_cfg, rule_id, active_resolver))
    for rule_id, cross in CROSS_RULES.items():
        rule_cfg = cfg["rules"].get(rule_id)
        if rule_cfg and rule_cfg.get("enabled", True):
            findings.extend(cross(ordered, shared, rule_cfg, rule_id, active_resolver))
    for rule_id, meta in META_RULES.items():
        rule_cfg = cfg["rules"].get(rule_id)
        if rule_cfg and rule_cfg.get("enabled", True):
            findings.extend(meta(ordered, rule_cfg, rule_id, findings, active_resolver))
    return sorted(findings, key=lambda f: f.ts)
