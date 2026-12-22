import errno
import json
import logging
import os
import stat
from pathlib import Path

import pytest

from hunterscope.ingest import load_events
from hunterscope.ingest.loader import expand_paths
from hunterscope.models import host_key, user_key


def test_samples_load_without_skips(loaded):
    assert loaded.skipped == 0
    assert set(loaded.sources) == {"entra", "ual", "windows", "email"}
    assert [e.ts for e in loaded.events] == sorted(e.ts for e in loaded.events)


def test_ndjson_json_array_and_graph_envelope(tmp_path):
    rec = {"createdDateTime": "2026-03-01T10:00:00Z", "userPrincipalName": "a@contoso.com",
           "ipAddress": "203.0.113.1", "status": {"errorCode": 0}}
    (tmp_path / "a.ndjson").write_text(json.dumps(rec) + "\n\n")
    (tmp_path / "b.json").write_text(json.dumps([rec, rec]))
    (tmp_path / "c.json").write_text(json.dumps({"value": [rec]}))
    res = load_events([tmp_path / n for n in ("a.ndjson", "b.json", "c.json")])
    assert len(res.events) == 4 and res.skipped == 0


def test_bad_records_are_counted_not_fatal(tmp_path):
    good = {"EventID": 4625, "TimeCreated": "2026-03-01T10:00:00Z", "Computer": "h"}
    p = tmp_path / "x.ndjson"
    p.write_text("\n".join([json.dumps(good), "{not json", json.dumps({"foo": 1}),
                            json.dumps({"EventID": "x", "TimeCreated": "bad"})]))
    res = load_events([p])
    assert len(res.events) == 1 and res.skipped == 3


def test_ual_client_ip_port_stripped_and_naive_time_is_utc(tmp_path):
    p = tmp_path / "u.ndjson"
    p.write_text(json.dumps({"CreationTime": "2026-03-01T10:00:00", "Operation": "UserLoggedIn",
                             "UserId": "a@contoso.com", "ClientIP": "203.0.113.5:51234"}))
    e = load_events([p]).events[0]
    assert e.ip == "203.0.113.5" and e.ts.utcoffset().total_seconds() == 0


def test_identity_keys():
    assert user_key("CONTOSO\\JKowalski") == user_key("jkowalski@contoso.com") == "jkowalski"
    assert host_key("SRV-DB01.contoso.com") == "srv-db01"


def test_windows_logon_uses_target_account_not_machine_subject():
    from hunterscope.ingest.parsers import parse_windows

    rec = {"EventID": 4625, "TimeCreated": "2026-03-01T10:00:00Z", "Hostname": "WS1.contoso.com",
           "SubjectUserName": "WS1$", "SubjectDomainName": "CONTOSO", "TargetUserName": "jkowalski",
           "TargetDomainName": "CONTOSO", "IpAddress": "203.0.113.7"}
    e = parse_windows(rec)
    assert (e.user, e.host, e.ip, e.outcome) == ("CONTOSO\\jkowalski", "WS1.contoso.com", "203.0.113.7", "failure")
    assert parse_windows({**rec, "IpAddress": "-"}).ip is None


def test_windows_process_event_security_4688_shape():
    from hunterscope.ingest.parsers import parse_windows

    rec = {"EventID": 4688, "TimeCreated": "2026-03-01T10:00:00Z", "Hostname": "ws1", "SubjectUserName": "pgustavo",
           "SubjectDomainName": "THESHIRE", "NewProcessName": "C:\\x\\a.exe", "CommandLine": "a.exe /c"}
    e = parse_windows(rec)
    assert (e.user, e.app, e.command_line) == ("THESHIRE\\pgustavo", "C:\\x\\a.exe", "a.exe /c")


def test_windows_timestamp_variants_across_exporters():
    from hunterscope.ingest.parsers import detect_source, parse_windows

    for key, value in [("TimeCreated", "2026-03-01T10:00:00Z"), ("@timestamp", "2026-03-01T10:00:00.123Z"),
                       ("EventTime", "2026-03-01 10:00:00"), ("UtcTime", "2026-03-01 10:00:00.123")]:
        rec = {"EventID": 1, key: value, "Hostname": "h", "CommandLine": "x"}
        assert detect_source(rec) == "windows"
        assert parse_windows(rec).ts.year == 2026


SIGNIN = {"createdDateTime": "2026-03-01T10:00:00Z", "userPrincipalName": "a@contoso.com",
          "ipAddress": "203.0.113.1", "status": {"errorCode": 0}}


def _write(path, *records):
    path.write_text("\n".join(json.dumps(r) for r in records), encoding="utf-8")
    return path


@pytest.mark.parametrize("status", [
    None, {}, "0", [], {"errorCode": None}, {"errorCode": ""}, {"errorCode": "abc"}, {"errorCode": False},
    {"errorCode": 0.7}, {"errorCode": -1}, {"errorCode": []}, {"errorCode": float("nan")},
])
def test_entra_without_usable_error_code_is_unknown_not_success(tmp_path, status):
    res = load_events([_write(tmp_path / "e.ndjson", {**SIGNIN, "status": status})])
    assert res.skipped == 0
    event = res.events[0]
    assert (event.outcome, event.error_code) == ("unknown", None)
    assert "unknown" in event.detail["reason"]


def test_entra_absent_status_is_unknown(tmp_path):
    rec = {k: v for k, v in SIGNIN.items() if k != "status"}
    assert load_events([_write(tmp_path / "e.ndjson", rec)]).events[0].outcome == "unknown"


@pytest.mark.parametrize("code,outcome", [(0, "success"), ("0", "success"), (0.0, "success"),
                                          (50126, "failure"), ("50126", "failure")])
def test_entra_usable_error_codes(tmp_path, code, outcome):
    res = load_events([_write(tmp_path / "e.ndjson", {**SIGNIN, "status": {"errorCode": code}})])
    assert (res.events[0].outcome, res.events[0].error_code) == (outcome, int(code))


def test_malformed_optional_objects_do_not_abort(tmp_path):
    entra = {**SIGNIN, "location": "PL", "ipAddress": 5}
    geo = {**SIGNIN, "location": {"countryOrRegion": "PL", "geoCoordinates": [1, 2]}}
    ual = {"CreationTime": "2026-03-01T10:00:00", "Operation": "New-InboxRule", "ClientIP": ["x"],
           "Parameters": ["x", None, {"Name": "Name", "Value": "r"}]}
    res = load_events([_write(tmp_path / "e.ndjson", entra, geo, ual, {**ual, "Parameters": 5})])
    assert len(res.events) == 4 and res.skipped == 0
    assert [e.detail["params"] for e in res.events if e.source == "ual"] == [{"Name": "r"}, {}]


@pytest.mark.parametrize("content", [
    b"null", b"42", b"true", b'"text"', b"[null, 1, \"x\", [], {}]", b'{"value": null}', b"{broken",
    b"\xff\xfe{\x00}\x00", b'{"a": "\xb3"}', b"[" * 100_000, b"9" * 5000,
])
def test_broken_file_does_not_stop_the_others(tmp_path, content):
    (tmp_path / "a_bad.json").write_bytes(content)
    _write(tmp_path / "b_good.ndjson", SIGNIN)
    res = load_events([tmp_path])
    assert len(res.events) == 1
    assert res.skipped >= 1 and len(res.diagnostics) == res.skipped
    assert all(d.path.endswith("a_bad.json") and d.reason for d in res.diagnostics)


@pytest.mark.parametrize("bad", [
    {**SIGNIN, "createdDateTime": "nope"},
    {**SIGNIN, "createdDateTime": "0001-01-01T00:00:00+01:00"},
    {**SIGNIN, "userPrincipalName": ["x"]},
    {"EventID": float("inf"), "TimeCreated": "2026-03-01T10:00:00Z"},
    {"EventID": 1, "TimeCreated": None},
])
def test_hostile_record_does_not_stop_the_file(tmp_path, bad):
    res = load_events([_write(tmp_path / "x.ndjson", bad, SIGNIN)])
    assert len(res.events) == 1 and res.skipped == 1
    assert res.diagnostics[0].record == 1


def test_unicode_line_separator_inside_ndjson_string(tmp_path):
    line = json.dumps({**SIGNIN, "appDisplayName": "a\u2028b"}, ensure_ascii=False)
    p = tmp_path / "x.ndjson"
    p.write_text(line + "\r\n" + line + "\r\n", encoding="utf-8")
    res = load_events([p])
    assert len(res.events) == 2 and res.skipped == 0


def test_unreadable_inputs_are_reported(tmp_path):
    (tmp_path / "dir.json").mkdir()
    _write(tmp_path / "dir.json" / "inner.ndjson", SIGNIN)
    res = load_events([tmp_path, tmp_path / "missing.json", tmp_path / "missing.eml"])
    assert len(res.events) == 1 and res.skipped == 2
    assert all("cannot read" in d.reason for d in res.diagnostics)


def test_broken_eml_does_not_stop_the_others(tmp_path):
    (tmp_path / "a.eml").write_text("not an email")
    _write(tmp_path / "b.ndjson", SIGNIN)
    res = load_events([tmp_path])
    assert len(res.events) == 1 and res.skipped == 1
    assert res.diagnostics[0].reason.startswith("invalid e-mail")


def test_diagnostics_and_log_never_contain_record_content(tmp_path, caplog):
    secret = "S3CR3T-value"
    p = tmp_path / "x.ndjson"
    p.write_text("\n".join([
        "{" + secret,
        json.dumps({"foo": secret}),
        json.dumps({**SIGNIN, "createdDateTime": secret}),
        json.dumps({"EventID": secret, "TimeCreated": "2026-03-01T10:00:00Z"}),
        json.dumps(secret),
    ]))
    with caplog.at_level(logging.WARNING):
        res = load_events([p])
    assert res.skipped == 5 and [d.record for d in res.diagnostics] == [1, 2, 3, 4, 5]
    assert secret not in repr(res.diagnostics) and secret not in caplog.text
    assert "x.ndjson" in caplog.text and "+2 more" in caplog.text


def test_diagnostics_and_log_samples_are_bounded(tmp_path, caplog):
    paths = [tmp_path / "x.ndjson", tmp_path / "y.ndjson"]
    for path, count in zip(paths, (1500, 7), strict=True):
        path.write_text("x\n" * count)

    res = load_events(paths)

    assert res.skipped == 1507 and len(res.diagnostics) == 1000
    assert [(d.path, d.record) for d in res.diagnostics] == [(str(paths[0]), n) for n in range(1, 1001)]
    warnings = [record.getMessage() for record in caplog.records if record.name == "hunterscope.ingest.loader"]
    assert warnings == [
        f"ingest: skipped {count} item(s) in {str(path)!r}: record/line 1: invalid JSON; "
        f"record/line 2: invalid JSON; record/line 3: invalid JSON; +{count - 3} more"
        for path, count in zip(paths, (1500, 7), strict=True)
    ]


def test_overlapping_inputs_load_each_file_once(tmp_path, monkeypatch):
    sub = tmp_path / "sub"
    sub.mkdir()
    p = _write(sub / "a.ndjson", SIGNIN)
    monkeypatch.chdir(tmp_path)
    res = load_events([p, p, sub, tmp_path, "sub/a.ndjson", "sub/../sub/a.ndjson"])
    assert len(res.events) == 1 and res.skipped == 0


@pytest.mark.parametrize("link_type", ["symlink", "hardlink"])
def test_linked_inputs_load_each_file_once(tmp_path, link_type):
    path = _write(tmp_path / "original.ndjson", SIGNIN)
    link = tmp_path / "alias.ndjson"
    try:
        if link_type == "symlink":
            link.symlink_to(path)
        else:
            link.hardlink_to(path)
    except NotImplementedError as exc:
        pytest.skip(f"{link_type} is unavailable: {exc}")
    except OSError as exc:
        if exc.errno not in {errno.EACCES, errno.EPERM, errno.ENOSYS, errno.ENOTSUP} and getattr(
            exc, "winerror", None
        ) not in {1, 50, 1314}:
            raise
        pytest.skip(f"cannot create {link_type} on this filesystem: {exc}")

    res = load_events([path, link, tmp_path])
    assert len(res.events) == 1 and res.skipped == 0


def test_identical_copies_are_distinct_files(tmp_path):
    _write(tmp_path / "a.ndjson", SIGNIN)
    _write(tmp_path / "b.ndjson", SIGNIN)
    assert len(load_events([tmp_path]).events) == 2


@pytest.mark.skipif(not hasattr(os, "mkfifo"), reason="needs POSIX FIFOs")
def test_fifo_inside_directory_is_ignored_and_direct_input_is_reported(tmp_path, monkeypatch):
    fifo = tmp_path / "pipe.json"
    os.mkfifo(fifo)
    p = _write(tmp_path / "a.ndjson", SIGNIN)
    assert expand_paths([tmp_path]) == [p]

    open_path = Path.open

    def guard_open(path, *args, **kwargs):
        assert path != fifo, "opening a FIFO would block"
        return open_path(path, *args, **kwargs)

    monkeypatch.setattr(Path, "open", guard_open)
    res = load_events([fifo, tmp_path])
    assert len(res.events) == 1 and res.skipped == 1
    diagnostic, = res.diagnostics
    assert (diagnostic.path, diagnostic.record, diagnostic.reason) == (str(fifo), None, "not a regular file")


@pytest.mark.parametrize("suffix", [".json", ".eml"])
@pytest.mark.parametrize("mode", [stat.S_IFIFO, stat.S_IFSOCK, stat.S_IFCHR, stat.S_IFBLK])
def test_special_inputs_are_rejected_before_opening(tmp_path, monkeypatch, suffix, mode):
    special = tmp_path / f"special{suffix}"
    special.touch()
    good = _write(tmp_path / "good.ndjson", SIGNIN)
    stat_path = Path.stat
    open_path = Path.open

    def fake_stat(path, *args, **kwargs):
        info = stat_path(path, *args, **kwargs)
        if path == special:
            return os.stat_result((mode, *info[1:]))
        return info

    def guard_open(path, *args, **kwargs):
        assert path != special, "special input must not be opened"
        return open_path(path, *args, **kwargs)

    monkeypatch.setattr(Path, "stat", fake_stat)
    monkeypatch.setattr(Path, "open", guard_open)
    res = load_events([special, good])
    assert len(res.events) == 1 and res.skipped == 1
    diagnostic, = res.diagnostics
    assert (diagnostic.path, diagnostic.record, diagnostic.reason) == (str(special), None, "not a regular file")
