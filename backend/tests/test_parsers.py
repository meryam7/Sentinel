from datetime import UTC, datetime
from zoneinfo import ZoneInfo

import pytest

from app.ingestion.normalize import (
    Fingerprinter,
    ParsedEvent,
    RecordError,
    extract_ip,
    from_mapping,
    infer_category,
    parse_ip,
    parse_syslog_timestamp,
    parse_timestamp,
    redact,
)
from app.ingestion.parsers import (
    FileError,
    detect_format,
    parse_access,
    parse_application,
    parse_auth,
    parse_file,
    parse_firewall,
    validate_content,
)

NOW = datetime(2026, 12, 1, 12, tzinfo=UTC)
TZ = ZoneInfo("UTC")
PARIS = ZoneInfo("Europe/Paris")
ACCESS = '203.0.113.7 - bob [30/Nov/2026:10:00:00 +0200] "GET /a?token=abc123 HTTP/1.1" 404 12 "-" "curl/8"'


@pytest.mark.parametrize(("text", "expected"), [
    ("2026-11-30T10:00:00Z", datetime(2026, 11, 30, 10, tzinfo=UTC)),
    ("2026-11-30T10:00:00+02:00", datetime(2026, 11, 30, 8, tzinfo=UTC)),
    ("2026-11-30 10:00:00,250", datetime(2026, 11, 30, 10, 0, 0, 250000, tzinfo=UTC)),
    ("30/Nov/2026:10:00:00 +0200", datetime(2026, 11, 30, 8, tzinfo=UTC)),
    ("1796032800", datetime(2026, 11, 30, 10, tzinfo=UTC)),
    ("1796032800000", datetime(2026, 11, 30, 10, tzinfo=UTC)),
])
def test_timestamps_become_utc(text, expected):
    assert parse_timestamp(text, TZ, NOW) == expected


def test_naive_timestamps_use_the_chosen_zone():
    assert parse_timestamp("2026-07-01 10:00:00", PARIS, NOW).hour == 8
    assert parse_timestamp("2026-11-30 10:00:00", PARIS, NOW).hour == 9


@pytest.mark.parametrize("bad", ["", None, "yesterday", "1970-01-01", "2999-01-01", "99999999999999999999"])
def test_bad_timestamps_are_rejected(bad):
    with pytest.raises(RecordError):
        parse_timestamp(bad, TZ, NOW)


def test_syslog_year_is_inferred():
    january = datetime(2027, 1, 2, tzinfo=UTC)
    assert parse_syslog_timestamp("Dec 31 23:59:59", TZ, january).year == 2026
    assert parse_syslog_timestamp("Jan  1 00:00:01", TZ, january).year == 2027
    assert parse_syslog_timestamp("Feb 29 10:00:00", TZ, NOW).year == 2024


def test_addresses():
    assert parse_ip("10.0.0.1:443") == "10.0.0.1"
    assert parse_ip("[2001:DB8::1]:80") == "2001:db8::1"
    assert parse_ip("::ffff:10.0.0.1") == "10.0.0.1"
    assert parse_ip("999.1.1.1") is None
    assert extract_ip("connection from 192.0.2.5 at 12:30:45") == "192.0.2.5"
    assert extract_ip("at 12:30:45 nothing") is None


def test_redaction():
    text = redact('login password=hunter2 token: "abc" authorization: Bearer xyz.123 user=bob')
    assert not any(s in text for s in ("hunter2", "abc", "xyz"))
    assert "user=bob" in text


def test_access_line():
    e = parse_access(ACCESS, TZ, NOW)
    assert (e.src_ip, e.username, e.method, e.status_code, e.outcome) == ("203.0.113.7", "bob", "GET", 404, "failure")
    assert e.path == "/a?token=[redacted]"
    assert e.ts.hour == 8


def test_access_line_with_binary_request():
    e = parse_access(r'203.0.113.7 - - [30/Nov/2026:10:00:00 +0000] "\x16\x03\x01" 400 0 "-" "-"', TZ, NOW)
    assert (e.action, e.method) == ("malformed_request", None)


@pytest.mark.parametrize(("message", "action", "outcome", "user"), [
    ("Failed password for invalid user admin from 192.0.2.1 port 22 ssh2", "login", "failure", "admin"),
    ("Accepted publickey for deploy from 192.0.2.1 port 22 ssh2", "login", "success", "deploy"),
    ("Invalid user test from 192.0.2.1 port 22", "invalid_user", "unknown", "test"),
    ("pam_unix(sshd:session): session opened for user root(uid=0) by (uid=0)", "session_opened", "success", "root"),
])
def test_auth_lines(message, action, outcome, user):
    e = parse_auth(f"Nov 30 10:00:00 web01 sshd[99]: {message}", TZ, NOW)
    assert (e.category, e.action, e.outcome, e.username) == ("authentication", action, outcome, user)


def test_ssh_user_name_cannot_spoof_the_address():
    e = parse_auth("Nov 30 10:00:00 h sshd[9]: Failed password for invalid user x from 192.0.2.9 port 22 ssh2", TZ, NOW)
    assert e.src_ip == "192.0.2.9"


def test_firewall_line():
    e = parse_firewall("Nov 30 10:00:00 gw kernel: [UFW BLOCK] IN=eth0 SRC=192.0.2.1 DST=10.0.0.1 LEN=60 PROTO=TCP "
                       "DPT=3389", TZ, NOW)
    assert (e.category, e.outcome, e.dst_port, e.dst_ip) == ("firewall", "failure", 3389, "10.0.0.1")


def test_application_line():
    e = parse_application("2026-11-30 10:00:00,123 ERROR [auth] login failed user=bob ip=192.0.2.4 duration=3", TZ, NOW)
    assert (e.category, e.outcome, e.username, e.src_ip, e.session_seconds) == (
        "authentication", "failure", "bob", "192.0.2.4", 3)


def test_log_words_are_not_mistaken_for_logins():
    assert infer_category("log info written", has_http=False, has_port=False) == "application"
    assert infer_category("user login", has_http=False, has_port=False) == "authentication"


def test_structured_record_aliases():
    e = from_mapping({"Time": "2026-11-30T10:00:00Z", "User": "amy", "Source IP": "192.0.2.3", "event_type": "Login",
                      "status": "failed", "country": "fr"}, TZ, NOW)
    assert (e.username, e.src_ip, e.action, e.outcome, e.category, e.country) == (
        "amy", "192.0.2.3", "login", "failure", "authentication", "FR")


@pytest.mark.parametrize("record", [
    {"time": "2026-11-30T10:00:00Z", "ip": "not-an-ip", "action": "x"},
    {"time": "2026-11-30T10:00:00Z"},
    {"action": "x"},
])
def test_unusable_records(record):
    with pytest.raises(RecordError):
        from_mapping(record, TZ, NOW)


def _write(tmp_path, text, name="f.log"):
    path = tmp_path / name
    path.write_bytes(text if isinstance(text, bytes) else text.encode())
    return path


@pytest.mark.parametrize(("text", "expected"), [
    (ACCESS, "access"),
    ("Nov 30 10:00:00 h sshd[1]: Failed password for a from 192.0.2.1 port 1 ssh2", "auth"),
    ("Nov 30 10:00:00 gw kernel: [UFW BLOCK] IN=eth0 SRC=192.0.2.1 DST=10.0.0.1", "firewall"),
    ("2026-11-30 10:00:00 INFO started", "application"),
    ("timestamp;user;ip\n2026-11-30T10:00:00Z;a;192.0.2.1", "csv"),
    ('{"time": "2026-11-30T10:00:00Z", "action": "x"}', "json"),
])
def test_format_detection(tmp_path, text, expected):
    assert detect_format(_write(tmp_path, text)) == expected


def test_unknown_format(tmp_path):
    with pytest.raises(FileError):
        detect_format(_write(tmp_path, "hello\nworld"))


@pytest.mark.parametrize("content", [b"", b"  \n", b"PK\x03\x04abc", b"MZ\x90\x00", b"a\x00b", bytes(range(1, 32)) * 9])
def test_binary_and_empty_files_are_refused(tmp_path, content):
    with pytest.raises(FileError):
        validate_content(_write(tmp_path, content))


def _parse(path, fmt, max_line=1000):
    return list(parse_file(path, fmt, TZ, NOW, max_line))


def test_csv_with_broken_rows(tmp_path):
    rows = _parse(_write(tmp_path, "timestamp,user\n2026-11-30T10:00:00Z,a\n2026-11-30T10:00:00Z\nnope,b\n"), "csv")
    assert [r[2] for r in rows] == [None, "wrong number of columns", "unrecognized timestamp"]


def test_json_shapes(tmp_path):
    record = '{"time": "2026-11-30T10:00:00Z", "source": {"ip": "192.0.2.8"}, "action": "x"}'
    for text in (f"[{record}]", f'{{"events": [{record}]}}', f"{record}\n{record}", record):
        assert _parse(_write(tmp_path, text), "json")[0][1].src_ip == "192.0.2.8"
    rows = _parse(_write(tmp_path, f'{record}\n{{bad\n[1]\n'), "json")
    assert [r[2] for r in rows] == [None, "malformed JSON", "record is not a JSON object"]


def test_overlong_line_is_skipped(tmp_path):
    rows = _parse(_write(tmp_path, "x" * 5000 + "\n" + ACCESS + "\n"), "access")
    assert (rows[0][2], rows[1][2]) == ("line too long", None)


def test_fingerprints():
    second = ParsedEvent(ts=NOW, category="web", action="a")
    precise = ParsedEvent(ts=NOW.replace(microsecond=5), category="web", action="a")
    first, again = Fingerprinter(), Fingerprinter()
    a, b = first(second), first(second)
    assert a != b, "identical lines with one-second stamps are separate events"
    assert [again(second), again(second)] == [a, b], "but importing the file again gives the same identities"
    assert first(precise) == first(precise)
    named = ParsedEvent(ts=NOW, category="web", action="a", event_id="42")
    assert first(named) == first(named)
