"""Identity-safe triage: domains never merge, short names must be unambiguous, bare names stay unconfirmed."""

import json

import pytest
from typer.testing import CliRunner

from helpers import SAMPLES, signin, ts
from hunterscope.cli import app
from hunterscope.config.loader import load_rules_config
from hunterscope.models import Event
from hunterscope.triage import UNCONFIRMED_SUFFIX, AmbiguousIdentityError, build_dossier, parse_timerange

runner = CliRunner()
DAY = parse_timerange("24h")
A, B, IP = "jkowalski@contoso.com", "jkowalski@fabrikam.com", "203.0.113.9"


@pytest.fixture
def plain():
    return load_rules_config()


def with_identity(**identity):
    cfg = load_rules_config()
    cfg["identity"] = identity
    return cfg


def dossier(events, target, cfg, kind="user", **kw):
    return build_dossier(events, kind, target, DAY, cfg, **kw)


def users(d):
    return sorted({e.user for e in d.events})


def logon(when, user="u", host="h", ip=IP):
    return Event(ts=when, source="windows", action="logon", outcome="success", user=user, host=host, ip=ip)


def test_qualified_target_selects_only_its_own_domain(plain):
    events = [signin(ts(2, 9, 0), user=A), signin(ts(2, 9, 1), user=B),
              signin(ts(2, 9, 2), user="JKowalski@Contoso.com")]
    d = dossier(events, A, plain)
    assert len(d.events) == 2 and B not in users(d)
    assert d.identity_key == f"user:upn:{A}" and d.identity_confirmed is True and d.target == A
    assert [r.user for r in d.related] == [B]  # the namesake is another account, not "the target itself"


def test_short_name_resolves_a_single_qualified_identity(plain):
    d = dossier([signin(ts(2, 9, 0), user=A)], "jkowalski", plain)
    assert d.identity_key == f"user:upn:{A}" and d.target == "jkowalski" and not d.notes


@pytest.mark.parametrize("other", [B, "FABRIKAM\\jkowalski", "CONTOSO\\jkowalski"])
def test_short_name_with_several_identities_is_an_error(plain, other):
    events = [signin(ts(2, 9, 0), user=A), signin(ts(2, 9, 1), user=other)]
    with pytest.raises(AmbiguousIdentityError, match="several user identities") as exc:
        dossier(events, "jkowalski", plain)
    assert A in str(exc.value) and other.lower() in str(exc.value)


def test_ambiguity_is_judged_on_the_whole_input_not_only_the_window(plain):
    events = [signin(ts(1, 1, 0), user=B), signin(ts(20, 9, 0), user=A)]
    with pytest.raises(AmbiguousIdentityError):
        dossier(events, "jkowalski", plain)


def test_explicit_aliases_link_formats(plain):
    cfg = with_identity(user_aliases={"CONTOSO\\jkow": A})
    events = [signin(ts(2, 9, 0), user=A), logon(ts(2, 9, 1), user="CONTOSO\\jkow")]
    for target in ("jkowalski", "jkow", A, "contoso\\jkow"):
        d = dossier(events, target, cfg)
        assert len(d.events) == 2 and d.identity_key == f"user:upn:{A}" and d.related == []


def test_bare_name_events_are_not_added_to_a_confirmed_identity(plain):
    events = [logon(ts(2, 9, 0), user="jkowalski"), signin(ts(2, 9, 1), user=A)]
    d = dossier(events, "jkowalski", plain)
    assert users(d) == [A] and "bare name" in " ".join(d.notes)
    assert [r.user for r in d.related] == ["jkowalski"]

    loose = dossier(events, "jkowalski", plain, unconfirmed=True)
    assert users(loose) == ["jkowalski"] and loose.identity_confirmed is False and loose.identity_key is None
    assert loose.target == "jkowalski" + UNCONFIRMED_SUFFIX

    linked = dossier(events, "jkowalski", with_identity(user_aliases={"jkowalski": A}))
    assert len(linked.events) == 2 and linked.identity_confirmed is True


def test_only_bare_events_are_shown_and_marked(plain):
    d = dossier([logon(ts(2, 9, 0), user="svc")], "svc", plain)
    assert d.identity_confirmed is False and d.identity_key is None and d.target.endswith(UNCONFIRMED_SUFFIX)
    assert d.to_dict()["identity_confirmed"] is False


def test_unparseable_account_name_matches_its_exact_text_only(plain):
    events = [logon(ts(2, 9, 0), user="NT AUTHORITY\\SYSTEM"), logon(ts(2, 9, 1), user="OTHER\\system")]
    d = dossier(events, "nt authority\\system", plain)
    assert users(d) == ["NT AUTHORITY\\SYSTEM"] and d.identity_confirmed is False


def test_unconfirmed_rejects_a_qualified_name(plain):
    with pytest.raises(ValueError, match="short name"):
        dossier([signin(ts(2, 9, 0), user=A)], A, plain, unconfirmed=True)


def test_hosts_keep_their_domain(plain):
    events = [logon(ts(2, 9, 0), host="db01.contoso.com"), logon(ts(2, 9, 1), host="DB01.fabrikam.com"),
              logon(ts(2, 9, 2), host="db01")]
    with pytest.raises(AmbiguousIdentityError, match="several host identities"):
        dossier(events, "db01", plain, kind="host")
    d = dossier(events, "db01.contoso.com", plain, kind="host")
    assert [e.host for e in d.events] == ["db01.contoso.com"] and d.identity_key == "host:fqdn:db01.contoso.com"
    cfg = with_identity(host_aliases={"db01": "db01.contoso.com"})
    assert len(dossier(events, "db01.contoso.com", cfg, kind="host").events) == 2


def _baseline_events(history_user):
    old = [signin(ts(d, 9, 0), user=history_user, loc=("Warsaw", "PL", 52.2, 21.0)) for d in range(1, 9)]
    new = signin(ts(20, 9, 0), user=A, ip="198.51.100.7", loc=("Lagos", "NG", 6.5, 3.4))
    return [*old, new]


def baseline_fired(events, target, cfg, kind="user"):
    return "new_sign_in_properties" in [f.rule_id for f in dossier(events, target, cfg, kind=kind).findings]


def test_baseline_uses_only_the_same_identity(plain):
    assert baseline_fired(_baseline_events(A), A, plain)  # control: own history makes the new country stand out
    assert not baseline_fired(_baseline_events(B), A, plain)  # a namesake's history is not a baseline
    assert not baseline_fired(_baseline_events("jkowalski"), A, plain)


def test_ip_pivot_keeps_domains_apart_and_skips_mixed_baselines(plain):
    events = [*_baseline_events(A), signin(ts(20, 9, 5), user=B, ip="198.51.100.7")]
    d = dossier(events, "198.51.100.7", plain, kind="ip")
    assert sorted(r.user for r in d.related) == [A, B]
    assert d.identity_key is None and d.identity_confirmed is None
    assert "new_sign_in_properties" not in [f.rule_id for f in d.findings]
    assert any("share the short name" in n for n in d.notes)


def _export(tmp_path, *accounts):
    path = tmp_path / "s.ndjson"
    path.write_text("\n".join(
        json.dumps({"createdDateTime": f"2026-03-02T09:0{i}:00Z", "userPrincipalName": user, "ipAddress": IP,
                    "status": {"errorCode": 0}})
        for i, user in enumerate(accounts)
    ), encoding="utf-8")
    return str(path)


def flat(result):
    return " ".join(result.stderr.split())


def test_cli_ambiguity_is_a_readable_error_without_traceback(tmp_path):
    for command in ("triage", "explain"):
        r = runner.invoke(app, [command, "-i", _export(tmp_path, A, B), "-u", "jkowalski"])
        assert r.exit_code == 2 and isinstance(r.exception, SystemExit)
        assert A in flat(r) and B in flat(r) and "user_aliases" in flat(r)


def test_cli_samples_need_an_explicit_alias_for_a_short_name():
    r = runner.invoke(app, ["triage", "-i", str(SAMPLES), "-u", "jkowalski"])
    assert r.exit_code == 2 and "contoso\\jkowalski" in flat(r) and A in flat(r)
    full = runner.invoke(app, ["triage", "-i", str(SAMPLES), "-u", A])
    assert full.exit_code == 0 and "not included" in flat(full)


def test_cli_unconfirmed_flag_and_validation(tmp_path):
    export = _export(tmp_path, A, "jkowalski")
    r = runner.invoke(app, ["triage", "-i", export, "-u", "jkowalski", "--unconfirmed"])
    assert r.exit_code == 0 and "[unconfirmed identity]" in r.stdout
    ex = runner.invoke(app, ["explain", "-i", export, "-u", "jkowalski", "--unconfirmed"])
    assert ex.exit_code == 0 and "[unconfirmed identity]" in ex.stdout
    for args in (["--ip", IP], ["-u", A]):
        bad = runner.invoke(app, ["triage", "-i", export, *args, "--unconfirmed"])
        assert bad.exit_code == 2 and isinstance(bad.exception, SystemExit)


def test_cli_bad_alias_config_is_a_usage_error(tmp_path):
    cfg = tmp_path / "c.yaml"
    cfg.write_text("identity:\n  user_aliases:\n    a: b\n", encoding="utf-8")
    r = runner.invoke(app, ["triage", "-i", _export(tmp_path, A), "-u", A, "--config", str(cfg)])
    assert r.exit_code == 2 and isinstance(r.exception, SystemExit)


@pytest.mark.parametrize("fmt", ["md", "json", "html"])
def test_cli_redaction_hides_the_target_under_every_spelling(tmp_path, fmt):
    cfg = tmp_path / "c.yaml"
    cfg.write_text(f"identity:\n  user_aliases:\n    'CONTOSO\\jkow': {A}\n", encoding="utf-8")
    export = _export(tmp_path, A, "CONTOSO\\jkow", "jkowalski")
    out = tmp_path / f"o.{fmt}"
    for extra in ([], ["--unconfirmed"]):
        r = runner.invoke(app, ["triage", "-i", export, "-u", "jkowalski", "--config", str(cfg), "--redact",
                                "-f", fmt, "-o", str(out), *extra])
        assert r.exit_code == 0
        assert "jkow" not in out.read_text(encoding="utf-8").lower()


def test_cli_save_warns_about_shared_case_keys_and_handover_redacts_unconfirmed(tmp_path):
    db = ["--db", str(tmp_path / "c.db")]
    r = runner.invoke(app, ["triage", "-i", _export(tmp_path, "jkowalski"), "-u", "jkowalski", "--save", *db])
    assert r.exit_code == 0 and "keyed by short user name" in flat(r)
    ho = runner.invoke(app, ["shift-summary", "--redact", *db])
    assert ho.exit_code == 0 and "jkowalski" not in ho.stdout.lower() and "unconfirmed identity" in ho.stdout
