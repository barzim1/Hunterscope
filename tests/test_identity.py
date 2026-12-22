from dataclasses import FrozenInstanceError

import pytest

from hunterscope.identity import IdentityResolver

# --------------------------------------------------------------------- users & collisions


def test_user_formats_preserve_domain_and_normalize_case():
    r = IdentityResolver()

    upn = r.resolve_user("  JKowalski@CONTOSO.COM.  ")
    assert upn.status == "resolved"
    assert upn.is_qualified
    assert upn.format == "upn"
    assert upn.domain == "contoso.com"
    assert upn.domain_kind == "dns"
    assert upn.name == "jkowalski"
    assert upn.canonical == "jkowalski@contoso.com"

    nt = r.resolve_user("CONTOSO\\JKowalski")
    assert nt.status == "resolved"
    assert nt.format == "downlevel"
    assert nt.domain == "contoso"
    assert nt.domain_kind == "netbios"
    assert nt.name == "jkowalski"
    assert nt.canonical == "contoso\\jkowalski"

    sam = r.resolve_user("JKowalski")
    assert sam.status == "unqualified"
    assert not sam.is_qualified
    assert sam.format == "sam"
    assert sam.domain is None
    assert sam.name == "jkowalski"
    assert sam.canonical == "jkowalski"


def test_user_collisions_across_domains_and_formats_do_not_merge():
    r = IdentityResolver()

    # Different DNS domains
    assert not r.same_user("jkowalski@contoso.com", "jkowalski@fabrikam.com")
    # Different NetBIOS domains
    assert not r.same_user("CONTOSO\\jkowalski", "FABRIKAM\\jkowalski")
    # Subdomain vs parent domain
    assert not r.same_user("jkowalski@sub.contoso.com", "jkowalski@contoso.com")
    # NetBIOS vs DNS without explicit domain alias
    assert not r.same_user("CONTOSO\\jkowalski", "jkowalski@contoso.com")
    # Bare sAMAccountName vs qualified identities
    assert not r.same_user("jkowalski", "jkowalski@contoso.com")
    assert not r.same_user("jkowalski", "CONTOSO\\jkowalski")
    # Machine account vs user account
    assert not r.same_user("CONTOSO\\ws01$", "CONTOSO\\ws01")
    # Entra guest UPN vs external/local UPNs
    guest = "alice_partner.com#EXT#@contoso.onmicrosoft.com"
    assert not r.same_user(guest, "alice@partner.com")
    assert not r.same_user(guest, "alice@contoso.com")


def test_explicit_domain_and_user_aliases_merge_safely():
    r = IdentityResolver(
        domain_aliases={"CONTOSO": "contoso.com", "contoso.local": "contoso.com"},
        user_aliases={
            "CONTOSO\\jkowalski": "jkowalski@contoso.com",
            "jan.kowalski@contoso.com": "jkowalski@contoso.com",
            "CONTOSO\\jan.kowalski": "jkowalski@contoso.com",
            "jkowalski": "jkowalski@contoso.com",
        },
    )

    assert r.same_user("CONTOSO\\JKowalski", "jkowalski@contoso.com")
    assert r.same_user("contoso.com\\JKowalski", "jkowalski@contoso.com")
    assert r.same_user("jkowalski@contoso.local", "jkowalski@contoso.com")
    assert r.same_user("CONTOSO\\jan.kowalski", "jkowalski@contoso.com")
    assert r.same_user("jkowalski", "jkowalski@contoso.com")
    assert r.resolve_user("CONTOSO\\jan.kowalski").alias_applied
    assert r.resolve_user("CONTOSO\\jan.kowalski").canonical == "jkowalski@contoso.com"
    assert r.resolve_user("jkowalski").is_qualified

    # Unaliased domain and subdomains must still stay separate
    assert not r.same_user("FABRIKAM\\jkowalski", "jkowalski@contoso.com")
    assert not r.same_user("jkowalski@sub.contoso.local", "jkowalski@sub.contoso.com")


def test_downlevel_and_upn_do_not_merge_without_explicit_user_alias():
    r = IdentityResolver(domain_aliases={"CONTOSO": "contoso.com"})
    assert not r.same_user("contoso.com\\JKowalski", "jkowalski@contoso.com")
    assert not r.same_user("CONTOSO\\JKowalski", "jkowalski@contoso.com")
    assert r.same_user("CONTOSO\\JKowalski", "contoso.com\\jkowalski")
    assert not r.same_user("fabrikam.com\\jkowalski", "jkowalski@contoso.com")


def test_unqualified_identities_never_match_by_short_name_alone():
    r = IdentityResolver()
    assert not r.same_user("jkowalski", "jkowalski")
    assert not r.same_user("JKowalski", "jkowalski")
    assert not r.same_host("srv-db01", "srv-db01")
    assert not r.same_host("SRV-DB01", "srv-db01")


def test_aliases_cannot_target_unqualified_identities():
    with pytest.raises(ValueError, match="user alias target must be qualified"):
        IdentityResolver(user_aliases={"alice@contoso.com": "alice", "bob@fabrikam.com": "alice"})
    with pytest.raises(ValueError, match="host alias target must be qualified"):
        IdentityResolver(host_aliases={"db01.contoso.com": "db01", "db01.fabrikam.com": "db01"})
    with pytest.raises(ValueError, match="user alias target must be qualified"):
        IdentityResolver(user_aliases={"a": "b"})
    with pytest.raises(ValueError, match="host alias target must be qualified"):
        IdentityResolver(host_aliases={"h1": "h2"})


def test_multi_hop_aliases_resolve_transitively():
    r = IdentityResolver(
        domain_aliases={"OLD": "MID", "mid": "contoso.com"},
        user_aliases={
            "OLD\\old.name": "mid.name@contoso.com",
            "mid.name@contoso.com": "jkowalski@contoso.com",
        },
        host_aliases={"old-srv": "mid-srv.contoso.com", "mid-srv.contoso.com": "srv-db01.contoso.com"},
    )
    assert r.same_user("OLD\\old.name", "jkowalski@contoso.com")
    assert r.same_host("old-srv", "srv-db01.contoso.com")


@pytest.mark.parametrize("raw", [
    None,
    "",
    "   ",
    "Jan Kowalski",
    "a@b@c.com",
    "CONTOSO\\user@contoso.com",
    "A\\B\\user",
    "@contoso.com",
    "user@",
    "CONTOSO\\",
    "\\user",
    "user/domain",
    "bad\x00user",
])
def test_ambiguous_or_invalid_users_never_merge(raw):
    r = IdentityResolver()
    ident = r.resolve_user(raw)
    assert ident.key is None
    assert ident.status in {"empty", "ambiguous", "invalid"}
    assert not ident.is_qualified
    assert not r.same_user(raw, raw)


# --------------------------------------------------------------------- hosts & collisions


def test_host_formats_and_collisions():
    r = IdentityResolver()

    fqdn = r.resolve_host("  SRV-DB01.CONTOSO.COM.  ")
    assert fqdn.status == "resolved"
    assert fqdn.is_qualified
    assert fqdn.format == "fqdn"
    assert fqdn.name == "srv-db01"
    assert fqdn.domain == "contoso.com"
    assert fqdn.canonical == "srv-db01.contoso.com"

    short = r.resolve_host("SRV-DB01")
    assert short.status == "unqualified"
    assert not short.is_qualified
    assert short.format == "short"
    assert short.domain is None
    assert short.canonical == "srv-db01"

    # Collisions must stay separate
    assert not r.same_host("srv-db01.contoso.com", "srv-db01.fabrikam.com")
    assert not r.same_host("srv-db01.prod.contoso.com", "srv-db01.dev.contoso.com")
    assert not r.same_host("srv-db01", "srv-db01.contoso.com")


def test_explicit_host_and_domain_aliases():
    r = IdentityResolver(
        domain_aliases={"contoso.local": "contoso.com"},
        host_aliases={"db01": "srv-db01.contoso.com"},
    )
    assert r.same_host("SRV-DB01.contoso.local.", "srv-db01.contoso.com")
    assert r.same_host("DB01", "srv-db01.contoso.com")
    assert r.resolve_host("db01").alias_applied
    assert not r.same_host("db01.other.com", "srv-db01.contoso.com")
    assert not r.same_host("srv-db01.sub.contoso.local", "srv-db01.sub.contoso.com")


def test_ip_literal_hosts_are_canonicalized_not_split():
    r = IdentityResolver()
    h = r.resolve_host("::ffff:10.0.0.5")
    assert h.format == "ip"
    assert h.is_qualified
    assert h.canonical == "10.0.0.5"
    assert r.same_host("010.000.000.005", "10.0.0.5")
    assert r.same_host("10.0.0.5", "::ffff:0a00:0005")
    assert r.same_host("2001:0DB8::1", "2001:db8::1")
    assert not r.same_host("10.0.0.5", "10.0.0.6")


@pytest.mark.parametrize("raw", [
    None,
    "",
    "   ",
    "srv db01",
    "srv-db01.contoso.com:443",
    ".contoso.com",
    "srv..contoso.com",
    "-bad.contoso.com",
    "bad-.contoso.com",
    "user@contoso.com",
    "CONTOSO\\srv",
    "a" * 64 + ".contoso.com",
    "srv\x0001",
])
def test_invalid_hosts_never_merge(raw):
    r = IdentityResolver()
    ident = r.resolve_host(raw)
    assert ident.key is None
    assert ident.status in {"empty", "invalid"}
    assert not ident.is_qualified
    assert not r.same_host(raw, raw)


# --------------------------------------------------------------------- validation & isolation


def test_conflicting_and_cyclic_and_invalid_aliases_fail_fast():
    with pytest.raises(ValueError, match="conflicting domain alias"):
        IdentityResolver(domain_aliases={"CONTOSO": "a.com", "contoso": "b.com"})
    with pytest.raises(ValueError, match="cyclic domain alias"):
        IdentityResolver(domain_aliases={"a.com": "b.com", "b.com": "a.com"})
    with pytest.raises(ValueError, match="invalid domain alias"):
        IdentityResolver(domain_aliases={"bad domain": "a.com"})

    with pytest.raises(ValueError, match="conflicting user alias"):
        IdentityResolver(user_aliases={"CONTOSO\\u": "u@a.com", "contoso\\U": "u@b.com"})
    with pytest.raises(ValueError, match="cyclic user alias"):
        IdentityResolver(user_aliases={"a@x.com": "b@x.com", "b@x.com": "a@x.com"})
    with pytest.raises(ValueError, match="invalid user alias"):
        IdentityResolver(user_aliases={"Jan Kowalski": "jkowalski@contoso.com"})

    with pytest.raises(ValueError, match="conflicting host alias"):
        IdentityResolver(host_aliases={"DB01": "a.contoso.com", "db01": "b.contoso.com"})
    with pytest.raises(ValueError, match="cyclic host alias"):
        IdentityResolver(host_aliases={"a.x.com": "b.x.com", "b.x.com": "a.x.com"})
    with pytest.raises(ValueError, match="invalid host alias"):
        IdentityResolver(host_aliases={"bad host": "srv.contoso.com"})


def test_no_global_state_and_immutability():
    domain_cfg = {"CONTOSO": "contoso.com"}
    user_cfg = {"jkowalski": "jkowalski@contoso.com"}
    host_cfg = {"db01": "srv-db01.contoso.com"}

    r1 = IdentityResolver.from_config({
        "domain_aliases": domain_cfg,
        "user_aliases": user_cfg,
        "host_aliases": host_cfg,
    })
    r2 = IdentityResolver.from_config(None)

    # Mutate caller dicts after construction
    domain_cfg["OTHER"] = "other.com"
    user_cfg["bob"] = "bob@other.com"
    host_cfg["web"] = "web.other.com"

    assert r1.same_user("CONTOSO\\jkowalski", "contoso.com\\jkowalski")
    assert r1.same_user("jkowalski", "jkowalski@contoso.com")
    assert not r1.same_user("CONTOSO\\jkowalski", "jkowalski@contoso.com")
    assert not r2.same_user("CONTOSO\\jkowalski", "contoso.com\\jkowalski")
    assert not r2.same_user("jkowalski", "jkowalski@contoso.com")
    assert not r1.same_user("bob", "bob@other.com")
    assert not r1.same_host("web", "web.other.com")

    with pytest.raises(FrozenInstanceError):
        r1.resolve_user("jkowalski").name = "other"  # type: ignore[misc]
    with pytest.raises(FrozenInstanceError):
        r1.resolve_host("db01").name = "other"  # type: ignore[misc]
    with pytest.raises(TypeError):
        r1.domain_aliases["x"] = "y"  # type: ignore[index]
