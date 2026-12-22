import copy
from pathlib import Path

import yaml

from helpers import cmd, signin, ts, ual
from hunterscope.detect import run_detections
from hunterscope.detect.sigma_rules import sigma_findings
from hunterscope.identity import IdentityResolver
from hunterscope.ingest.parsers import parse_windows
from hunterscope.models import Event
from hunterscope.sigma import load_ruleset

WAW = ("Warsaw", "PL", 52.2297, 21.0122)
SAO = ("Sao Paulo", "BR", -23.5505, -46.6333)
LSASS = "C:\\Windows\\System32\\lsass.exe"
SYSMON = "Microsoft-Windows-Sysmon/Operational"


def _with_identity(cfg, **identity):
    c = copy.deepcopy(cfg)
    c["identity"] = {"domain_aliases": {}, "user_aliases": {}, "host_aliases": {}, **identity}
    return c


def _ids(findings):
    return [f.rule_id for f in findings]


def _phish(when, user):
    return Event(
        ts=when, source="email", action="email_received", outcome="success", user=user,
        detail={
            "from_addr": "a@evil.example.net", "from_name": "A", "subject": "urgent",
            "reply_to": "", "return_path": "", "urls": [], "attachments": [],
            "spf": "fail", "dkim": "fail", "dmarc": "fail",
        },
    )


def _baseline_signin(day, user, country="PL", client="Browser", app="Exchange", ok=True):
    return Event(
        ts=ts(day, 8, 0), source="entra", action="signin", outcome="success" if ok else "failure",
        user=user, ip="192.0.2.1", country=country, app=app, error_code=0 if ok else 50126,
        detail={"client_app": client},
    )


def _lsass(host, when, src="C:\\Users\\Public\\dump.exe"):
    return Event(
        ts=when, source="windows", action="process_access", outcome="success",
        host=host, app=src, detail={"target_image": LSASS, "granted_access": "0x1410", "call_trace": ""},
    )


def _sysmon_enc(host, when):
    rec = {
        "EventID": 1, "TimeCreated": when, "Computer": host, "User": "CONTOSO\\u",
        "CommandLine": "powershell -enc AAAA", "Image": "C:\\Windows\\System32\\powershell.exe", "Channel": SYSMON,
    }
    return parse_windows(rec, keep_raw=True)


# ------------------------------------------------------------------ default config


def test_default_identity_config_is_empty(cfg):
    assert cfg["identity"] == {"domain_aliases": {}, "user_aliases": {}, "host_aliases": {}}


# ------------------------------------------------------------------ failures_then_success


def test_failures_then_success_isolates_domains_and_unqualified(cfg):
    cross_domain = [signin(ts(2, 9, i), ok=False, user="alice@contoso.com") for i in range(5)]
    cross_domain.append(signin(ts(2, 9, 10), user="alice@fabrikam.com"))
    assert "failures_then_success" not in _ids(run_detections(cross_domain, cfg))

    cross_format = [signin(ts(2, 9, i), ok=False, user="CONTOSO\\alice") for i in range(5)]
    cross_format.append(signin(ts(2, 9, 10), user="alice@contoso.com"))
    assert "failures_then_success" not in _ids(run_detections(cross_format, cfg))

    unqualified = [signin(ts(2, 9, i), ok=False, user="alice") for i in range(5)]
    unqualified.append(signin(ts(2, 9, 10), user="alice"))
    assert "failures_then_success" not in _ids(run_detections(unqualified, cfg))

    aliased_cfg = _with_identity(cfg, user_aliases={"CONTOSO\\alice": "alice@contoso.com"})
    assert "failures_then_success" in _ids(run_detections(cross_format, aliased_cfg))


# ------------------------------------------------------------------ password_spray_ip


def test_password_spray_counts_distinct_domains_and_prevents_cross_domain_escalation(cfg):
    ip = "203.0.113.77"
    # Same local-part in 5 distinct domains = 5 distinct accounts
    evs = [
        signin(ts(2, 3, i * 2), ok=False, ip=ip, user=f"alice@domain{i}.example")
        for i in range(5)
    ]
    # Success on a DIFFERENT domain must NOT escalate severity to high
    evs.append(signin(ts(2, 3, 20), ip=ip, user="alice@other.example"))
    [f] = [x for x in run_detections(evs, cfg) if x.rule_id == "password_spray_ip"]
    assert f.severity == "medium" and "5 accounts targeted" in f.title

    # Unqualified users are not treated as confirmed accounts
    bare = [signin(ts(2, 3, i * 2), ok=False, ip=ip, user=f"user{i}") for i in range(6)]
    assert [x for x in run_detections(bare, cfg) if x.rule_id == "password_spray_ip"] == []

    # Explicit alias merges CONTOSO\alice with alice@contoso.com into 1 account (4 -> below min_accounts=5)
    dup = [
        signin(ts(2, 3, 0), ok=False, ip=ip, user="alice@contoso.com"),
        signin(ts(2, 3, 2), ok=False, ip=ip, user="CONTOSO\\alice"),
        signin(ts(2, 3, 4), ok=False, ip=ip, user="bob@contoso.com"),
        signin(ts(2, 3, 6), ok=False, ip=ip, user="carol@contoso.com"),
        signin(ts(2, 3, 8), ok=False, ip=ip, user="dave@contoso.com"),
    ]
    assert len([x for x in run_detections(dup, cfg) if x.rule_id == "password_spray_ip"]) == 1
    aliased_cfg = _with_identity(cfg, user_aliases={"CONTOSO\\alice": "alice@contoso.com"})
    assert [x for x in run_detections(dup, aliased_cfg) if x.rule_id == "password_spray_ip"] == []


# ------------------------------------------------------------------ mfa_fatigue & impossible_travel


def test_mfa_fatigue_isolates_domains_and_unqualified(cfg):
    cross = [signin(ts(2, 9, i * 2), ok=False, code=500121, user="alice@contoso.com") for i in range(5)]
    cross.append(signin(ts(2, 9, 12), user="alice@fabrikam.com"))
    assert "mfa_fatigue" not in _ids(run_detections(cross, cfg))

    bare = [signin(ts(2, 9, i * 2), ok=False, code=500121, user="alice") for i in range(5)]
    bare.append(signin(ts(2, 9, 12), user="alice"))
    assert "mfa_fatigue" not in _ids(run_detections(bare, cfg))

    nt_upn = [signin(ts(2, 9, i * 2), ok=False, code=500121, user="CONTOSO\\alice") for i in range(5)]
    nt_upn.append(signin(ts(2, 9, 12), user="alice@contoso.com"))
    assert "mfa_fatigue" not in _ids(run_detections(nt_upn, cfg))
    aliased_cfg = _with_identity(cfg, user_aliases={"CONTOSO\\alice": "alice@contoso.com"})
    assert "mfa_fatigue" in _ids(run_detections(nt_upn, aliased_cfg))


def test_impossible_travel_isolates_domains_and_unqualified(cfg):
    cross = [signin(ts(2, 8, 0), loc=WAW, user="alice@contoso.com"),
             signin(ts(2, 9, 0), loc=SAO, user="alice@fabrikam.com")]
    assert "impossible_travel" not in _ids(run_detections(cross, cfg))

    bare = [signin(ts(2, 8, 0), loc=WAW, user="alice"), signin(ts(2, 9, 0), loc=SAO, user="alice")]
    assert "impossible_travel" not in _ids(run_detections(bare, cfg))

    nt_upn = [signin(ts(2, 8, 0), loc=WAW, user="CONTOSO\\alice"),
              signin(ts(2, 9, 0), loc=SAO, user="alice@contoso.com")]
    assert "impossible_travel" not in _ids(run_detections(nt_upn, cfg))
    aliased_cfg = _with_identity(cfg, user_aliases={"CONTOSO\\alice": "alice@contoso.com"})
    assert "impossible_travel" in _ids(run_detections(nt_upn, aliased_cfg))


# ------------------------------------------------------------------ baseline & phishing


def test_baseline_isolates_domains_and_unqualified(cfg):
    hist = [_baseline_signin(d, "alice@fabrikam.com", country="PL") for d in range(1, 11)]
    assert [f for f in run_detections([_baseline_signin(20, "alice@contoso.com", country="BR")], cfg, history=hist)
            if f.rule_id == "new_sign_in_properties"] == []

    bare_hist = [_baseline_signin(d, "alice", country="PL") for d in range(1, 11)]
    assert [f for f in run_detections([_baseline_signin(20, "alice", country="BR")], cfg, history=bare_hist)
            if f.rule_id == "new_sign_in_properties"] == []

    aliased_cfg = _with_identity(cfg, user_aliases={"alice": "alice@fabrikam.com"})
    found = [f for f in run_detections([_baseline_signin(20, "alice", country="BR")], aliased_cfg, history=hist)
             if f.rule_id == "new_sign_in_properties"]
    assert len(found) == 1


def test_phish_then_new_signin_isolates_domains_and_unqualified(cfg):
    cross = [
        signin(ts(2, 7, 0), ip="192.0.2.10", user="alice@contoso.com"),
        _phish(ts(2, 9, 0), user="alice@fabrikam.com"),
        signin(ts(2, 10, 0), ip="203.0.113.50", user="alice@contoso.com"),
    ]
    assert "phish_then_new_signin" not in _ids(run_detections(cross, cfg))

    bare = [
        signin(ts(2, 7, 0), ip="192.0.2.10", user="alice"),
        _phish(ts(2, 9, 0), user="alice"),
        signin(ts(2, 10, 0), ip="203.0.113.50", user="alice"),
    ]
    assert "phish_then_new_signin" not in _ids(run_detections(bare, cfg))

    nt_upn = [
        signin(ts(2, 7, 0), ip="192.0.2.10", user="alice@contoso.com"),
        _phish(ts(2, 9, 0), user="CONTOSO\\alice"),
        signin(ts(2, 10, 0), ip="203.0.113.50", user="alice@contoso.com"),
    ]
    assert "phish_then_new_signin" not in _ids(run_detections(nt_upn, cfg))
    aliased_cfg = _with_identity(cfg, user_aliases={"CONTOSO\\alice": "alice@contoso.com"})
    assert "phish_then_new_signin" in _ids(run_detections(nt_upn, aliased_cfg))


# ------------------------------------------------------------------ sigma & lsass host grouping


def test_sigma_and_lsass_keep_domains_and_invalid_hosts_separate(tmp_path: Path, cfg):
    root = tmp_path / "sigma"
    root.mkdir()
    doc = {
        "title": "Encoded PS", "id": "sig-enc", "status": "test", "level": "high",
        "description": "test", "tags": ["attack.execution", "attack.t1059.001"],
        "logsource": {"category": "process_creation", "product": "windows"},
        "detection": {"selection": {"CommandLine|contains": "-enc"}, "condition": "selection"},
    }
    (root / "enc.yml").write_text(yaml.safe_dump(doc), encoding="utf-8")
    rs = load_ruleset(root)

    sigma_evs = [
        _sysmon_enc("ws1.contoso.com", "2026-03-02T10:00:00Z"),
        _sysmon_enc("ws1.fabrikam.com", "2026-03-02T10:01:00Z"),
        _sysmon_enc("ws1", "2026-03-02T10:02:00Z"),
        _sysmon_enc("bad host", "2026-03-02T10:03:00Z"),
        _sysmon_enc("bad host", "2026-03-02T10:04:00Z"),
    ]
    assert len(sigma_findings(sigma_evs, rs, cfg["sigma"])) == 5

    alias_res = IdentityResolver(domain_aliases={"contoso.local": "contoso.com"})
    aliased_evs = [
        _sysmon_enc("ws1.contoso.com", "2026-03-02T10:00:00Z"),
        _sysmon_enc("WS1.contoso.local", "2026-03-02T10:01:00Z"),
    ]
    assert len(sigma_findings(aliased_evs, rs, cfg["sigma"], resolver=alias_res)) == 1

    lsass_evs = [
        _lsass("ws1.contoso.com", ts(2, 9, 0)),
        _lsass("ws1.fabrikam.com", ts(2, 9, 1)),
        _lsass("ws1", ts(2, 9, 2)),
        _lsass("bad host", ts(2, 9, 3)),
        _lsass("bad host", ts(2, 9, 4)),
    ]
    assert len([f for f in run_detections(lsass_evs, cfg) if f.rule_id == "lsass_access"]) == 5


# ------------------------------------------------------------------ single-event & isolation


def test_single_event_detections_survive_unqualified_or_missing_identity(cfg):
    evs = [
        cmd(ts(2, 9, 0), "whoami /priv", host="ws1"),
        signin(ts(2, 2, 0), user="alice"),
        ual(ts(2, 9, 0), "New-InboxRule", ForwardTo="x@evil.test"),
        ual(ts(2, 9, 1), "Consent to application.", AppName="X", Scope="Mail.ReadWrite"),
        _phish(ts(2, 9, 2), user=None),
    ]
    got = set(_ids(run_detections(evs, cfg)))
    assert {"lotl_commandline", "off_hours_login", "suspicious_inbox_rule", "oauth_consent", "suspicious_email"} <= got


def test_explicit_resolver_is_isolated_between_runs(cfg):
    evs = [signin(ts(2, 9, i), ok=False, user="CONTOSO\\alice") for i in range(5)]
    evs.append(signin(ts(2, 9, 10), user="alice@contoso.com"))
    res_with_alias = IdentityResolver(user_aliases={"CONTOSO\\alice": "alice@contoso.com"})
    assert "failures_then_success" in _ids(run_detections(evs, cfg, resolver=res_with_alias))
    # Subsequent call without resolver must NOT inherit previous alias state
    assert "failures_then_success" not in _ids(run_detections(evs, cfg))
