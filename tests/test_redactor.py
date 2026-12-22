import pytest

from hunterscope.config.loader import load_redactor_config
from hunterscope.netutil import DEFAULT_INTERNAL_NETS, is_internal, normalize_ip, parse_ip
from hunterscope.redactor import Redactor, valid_pesel


@pytest.fixture
def red():
    return Redactor(load_redactor_config(), known_users=["jkowalski"], known_hosts=["srv-db01"])


@pytest.fixture
def strict_red():
    cfg = {**load_redactor_config(), "keep_public_ips": False}
    return Redactor(cfg, known_users=["jkowalski"], known_hosts=["srv-db01"])


def test_valid_pesel_checksum():
    assert valid_pesel("44051401359")
    assert not valid_pesel("44051401358")
    assert not valid_pesel("1234")


def test_pesel_redacted_only_when_checksum_valid(red):
    out = red.redact("id 44051401359 and order 12345678901")
    assert "44051401359" not in out and "PII_ID_1" in out
    assert "12345678901" in out


def test_same_user_gets_same_label_across_formats(red):
    out = red.redact("jkowalski@contoso.com / CONTOSO\\JKowalski / jkowalski")
    assert out == "USER_A@INTERNAL_DOMAIN / USER_A / USER_A"


def test_different_users_get_different_labels(red):
    out = red.redact("a@contoso.com b@contoso.com a@contoso.com")
    assert out == "USER_A@INTERNAL_DOMAIN USER_B@INTERNAL_DOMAIN USER_A@INTERNAL_DOMAIN"


def test_private_ip_masked_public_kept_by_default(red):
    out = red.redact("10.20.4.15 -> 203.0.113.50, again 10.20.4.15, other 192.168.1.1")
    assert out == "INTERNAL_IP_1 -> 203.0.113.50, again INTERNAL_IP_1, other INTERNAL_IP_2"


def test_public_ip_masked_when_configured(strict_red):
    out = strict_red.redact("203.0.113.50 and 203[.]0[.]113[.]50")
    assert out == "IP_1 and IP_1"


def test_invalid_ip_like_strings_untouched(red):
    assert red.redact("version 999.1.1.1 build") == "version 999.1.1.1 build"


def test_external_email_masked(red):
    assert red.redact("fwd to x@evil.test") == "fwd to EXT_EMAIL_1"


def test_fqdn_becomes_host_label_and_domain_label(red):
    out = red.redact("srv-db01.contoso.com ws9.contoso.com contoso.com")
    assert out == "HOST_1 HOST_2 INTERNAL_DOMAIN_1"


def test_username_inside_hostname_is_caught(red):
    assert "kowalski" not in red.redact("WS-JKOWALSKI").lower()


def test_extra_pattern(red):
    assert red.redact("badge EMP123456") == "badge EMPLOYEE_ID_1"


def test_hmac_labels_stable_across_runs_and_key_dependent():
    cfg = load_redactor_config()
    a = Redactor(cfg, key=b"k1").redact("jane@contoso.com")
    assert a == Redactor(cfg, key=b"k1").redact("jane@contoso.com")
    assert a != Redactor(cfg, key=b"k2").redact("jane@contoso.com")
    assert "jane" not in a


def test_mapping_roundtrip(red):
    red.redact("10.0.0.5 a@contoso.com")
    assert red.mapping() == {"INTERNAL_IP_1": "10.0.0.5", "USER_A": "a"}


def test_redaction_is_single_pass_no_cascade(red):
    assert red.redact("INTERNAL_IP_1") == "INTERNAL_IP_1"


# ----------------------------------------------------------------- netutil / IP classification


def test_redactor_config_default_internal_nets_match_netutil():
    assert tuple(load_redactor_config()["internal_networks"]) == DEFAULT_INTERNAL_NETS


@pytest.mark.parametrize("ip", [
    "0.0.0.0",
    "0.1.2.3",
    "10.20.4.15",
    "010.020.004.015",
    "10[.]20[.]4[.]15",
    "100.64.0.1",
    "100.127.255.254",
    "127.0.0.1",
    "127.255.255.254",
    "169.254.169.254",
    "172.16.0.1",
    "172.31.255.254",
    "192.168.1.1",
    "224.0.0.1",
    "255.255.255.255",
    "::",
    "0:0:0:0:0:0:0:0",
    "::1",
    "0:0:0:0:0:0:0:1",
    "fc00::1",
    "fd12:3456:789a::1",
    "fe80::1",
    "fe80::1%eth0",
    "fe80::1%12",
    "ff02::1",
    "::ffff:10.20.4.15",
    "::ffff:0a14:040f",
    "::ffff:127.0.0.1",
    "::ffff:169.254.169.254",
    "::ffff:100.64.0.5",
    "0:0:0:0:0:ffff:192.168.1.10",
    "[:][:]ffff[:]10[.]20[.]4[.]15",
])
def test_is_internal_classifies_non_public_addresses(ip):
    assert is_internal(ip)


@pytest.mark.parametrize("ip", [
    "1.1.1.1",
    "8.8.8.8",
    "100.63.255.255",
    "100.128.0.1",
    "172.15.255.255",
    "172.32.0.1",
    "192.0.2.1",
    "198.51.100.77",
    "203.0.113.50",
    "203[.]0[.]113[.]50",
    "2001:db8::1",
    "2001:DB8::1",
    "2001:0db8:0000:0000:0000:0000:0000:0001",
    "2001[:]db8[::]1",
    "[2001:db8::1]",
    "2606:2800:220:1:248:1893:25c8:1946",
    "::ffff:203.0.113.50",
    "::ffff:cb00:7132",
    "999.1.1.1",
    "not-an-ip",
    "fe80::1%",
    "fe80::1%eth0%extra",
    "",
])
def test_is_internal_rejects_public_doc_and_invalid_addresses(ip):
    assert not is_internal(ip)


@pytest.mark.parametrize("raw,expected", [
    ("2001:0DB8:0000:0000:0000:0000:0000:0001", "2001:db8::1"),
    ("2001[:]db8[::]1", "2001:db8::1"),
    ("2001[:]db8[:][:]1", "2001:db8::1"),
    ("[2001:db8::1]", "2001:db8::1"),
    ("fe80:0:0:0::1%eth0", "fe80::1"),
    ("::ffff:10.20.4.15", "10.20.4.15"),
    ("::ffff:0a14:040f", "10.20.4.15"),
    ("::ffff:cb00:7132", "203.0.113.50"),
    ("010.020.004.015", "10.20.4.15"),
    ("0:0:0:0:0:0:0:1", "::1"),
    ("0:0:0:0:0:0:0:0", "::"),
    ("[::]", "::"),
    ("999.1.1.1", None),
    ("fe80::1%", None),
    ("12:34:56", None),
])
def test_normalize_ip(raw, expected):
    assert normalize_ip(raw) == expected
    assert (parse_ip(raw) is not None) == (expected is not None)


@pytest.mark.parametrize("raw", [
    "9" * 5000 + ".1.1.1",
    "0" * 5000 + "1.1.1.1",
    "1." + "0" * 5000 + ".1.1",
    "0001.0002.0003.0004",
    "1234.1.1.1",
    "1.2.3",
    "1.2.3.4.5",
])
def test_parse_ip_rejects_overlong_and_malformed_ipv4_without_error(raw):
    assert parse_ip(raw) is None
    assert normalize_ip(raw) is None
    assert not is_internal(raw)


# ----------------------------------------------------------------- IPv6 & canonical redaction


def test_ipv6_internal_masked_public_kept_by_default(red):
    text = "from 2001:db8::1 via fe80::1%eth0 and fd12::5 to ::1 and :: (mapped ::ffff:10.0.0.7)"
    out = red.redact(text)
    assert "2001:db8::1" in out
    for secret in ("fe80::1", "eth0", "fd12::5", "to ::1", "::ffff:10.0.0.7"):
        assert secret not in out
    assert out == (
        "from 2001:db8::1 via INTERNAL_IP_1 and INTERNAL_IP_2 "
        "to INTERNAL_IP_3 and INTERNAL_IP_4 (mapped INTERNAL_IP_5)"
    )


def test_ipv4_loopback_cgnat_and_link_local_masked_by_default(red):
    out = red.redact("127.0.0.1 100.64.0.1 169.254.169.254 0.0.0.0 224.0.0.1 255.255.255.255")
    assert out == "INTERNAL_IP_1 INTERNAL_IP_2 INTERNAL_IP_3 INTERNAL_IP_4 INTERNAL_IP_5 INTERNAL_IP_6"


def test_same_ipv6_gets_same_label_across_representations(strict_red):
    text = (
        "2001:db8::1 "
        "2001:DB8::1 "
        "2001:0db8:0000:0000:0000:0000:0000:0001 "
        "2001[:]db8[::]1 "
        "2001[:]db8[:][:]1 "
        "[2001:db8::1]:443"
    )
    out = strict_red.redact(text)
    assert out == "IP_1 IP_1 IP_1 IP_1 IP_1 [IP_1]:443"
    assert strict_red.mapping() == {"IP_1": "2001:db8::1"}


def test_embedded_ipv4_in_ipv6_shares_label(strict_red):
    out = strict_red.redact("2001:db8::192.0.2.1 2001:db8::c000:201 2001:db8::192[.]0[.]2[.]1")
    assert out == "IP_1 IP_1 IP_1"
    assert strict_red.mapping() == {"IP_1": "2001:db8::c000:201"}


def test_ipv4_and_mapped_ipv6_and_zero_padded_share_label(red, strict_red):
    internal = (
        "10.20.4.15 10[.]20[.]4[.]15 010.020.004.015 "
        "::ffff:10.20.4.15 ::ffff:0a14:040f 0:0:0:0:0:ffff:10.20.4.15 [:][:]ffff[:]10[.]20[.]4[.]15"
    )
    assert red.redact(internal) == " ".join(["INTERNAL_IP_1"] * 7)
    assert red.mapping() == {"INTERNAL_IP_1": "10.20.4.15"}

    public = "203.0.113.50 203[.]0[.]113[.]50 ::ffff:203.0.113.50 ::ffff:cb00:7132"
    assert strict_red.redact(public) == "IP_1 IP_1 IP_1 IP_1"
    assert strict_red.mapping() == {"IP_1": "203.0.113.50"}


def test_link_local_zone_ids_and_loopback_brackets(red):
    out = red.redact("fe80::1 FE80:0:0:0::1 fe80::1%eth0 fe80::1%12 [::1]:443 [:][:]1 [::]:80")
    assert out == (
        "INTERNAL_IP_1 INTERNAL_IP_1 INTERNAL_IP_1 INTERNAL_IP_1 "
        "[INTERNAL_IP_2]:443 INTERNAL_IP_2 [INTERNAL_IP_3]:80"
    )
    assert "eth0" not in out


def test_hmac_labels_stable_across_ip_representations():
    cfg = {**load_redactor_config(), "keep_public_ips": False}
    r1 = Redactor(cfg, key=b"secret")
    r2 = Redactor(cfg, key=b"secret")
    assert r1.redact("2001:0DB8:0000:0000:0000:0000:0000:0001") == r2.redact("2001[:]db8[::]1")
    assert r1.redact("::ffff:0a14:040f") == r2.redact("10.20.4.15")
    assert r1.redact("2001:db8::1") != Redactor(cfg, key=b"other").redact("2001:db8::1")


def test_ipv6_non_ip_and_malformed_strings_untouched(strict_red):
    samples = [
        "09:41:22",
        "2026-03-11T09:41:22Z",
        "12:34:56.789",
        "00:1a:2b:3c:4d:5e",
        "AA:BB:CC:DD:EE:FF",
        "std::vector",
        "foo::bar",
        "::global",
        "obj::",
        "1:2:3:4:5:6:7:8:9",
        "2001:db8:::1",
        "2001:db8:::",
        "fe80::1::2",
        "2001:db8::1g",
        "cafe:2001:db8:1:2:3:4:5:6",
        "::ffff:999.1.1.1",
    ]
    for s in samples:
        assert strict_red.redact(s) == s, s


def test_ipv6_after_non_hex_label_and_before_punctuation(strict_red):
    assert strict_red.redact("ip:2001:db8::1") == "ip:IP_1"
    assert strict_red.redact("src:fe80::1") == "src:INTERNAL_IP_1"
    assert strict_red.redact("jkowalski:2001:db8::1") == "USER_A:IP_1"
    assert strict_red.redact("2001:db8::1: connection reset") == "IP_1: connection reset"
    assert strict_red.redact("2001:db8::1.") == "IP_1."


def test_custom_internal_networks_still_unwrap_ipv4_mapped():
    cfg = {**load_redactor_config(), "internal_networks": ["10.0.0.0/8"], "keep_public_ips": True}
    out = Redactor(cfg).redact("::ffff:10.0.0.1 192.168.1.1")
    assert out == "INTERNAL_IP_1 192.168.1.1"


def test_ipv6_regex_handles_long_colon_input_quickly(strict_red):
    # Sanity check against catastrophic backtracking on repetitive hex-colon strings.
    adversarial = "1111:" * 4000
    assert strict_red.redact(adversarial) == adversarial
