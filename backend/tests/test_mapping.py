"""Field mapping: files of different companies must end up as the same events."""
import json
import zipfile
from datetime import UTC, datetime, timedelta
from io import BytesIO
from pathlib import Path
from tempfile import TemporaryDirectory
from zoneinfo import ZoneInfo

import pytest
from openpyxl import Workbook

from app.ingestion import mapping
from app.ingestion.mapping import Adapter, MappingError, check, read_table, suggest
from app.ingestion.normalize import ALIASES, Fingerprinter, from_mapping
from app.ingestion.parsers import FileError, detect_format, parse_file, unique_headers

NOW = datetime(2026, 12, 1, 12, tzinfo=UTC)
FUTURE = datetime(2100, 1, 1, tzinfo=UTC)
TZ = ZoneInfo("UTC")
START = datetime(2026, 11, 10, 3, 0, tzinfo=UTC)
# (moment, account, address, succeeded): password guessing that ends in a sign-in.
ATTEMPTS = [(START + timedelta(seconds=10 * i), "root", "203.0.113.5", i == 12) for i in range(13)]


def _csv(header, rows, sep=","):
    return "\n".join(sep.join(f'"{c}"' for c in r) for r in [header, *rows]) + "\n"


OWN = _csv(["timestamp", "username", "src_ip", "action", "outcome"],
           [[t.isoformat(), u, ip, "login", "success" if ok else "failure"] for t, u, ip, ok in ATTEMPTS])
ENGLISH = _csv(["Event Timestamp", "Employee Name", "IP Address", "Activity Type", "Final Result", "Badge"],
               [[t.strftime("%m/%d/%Y %I:%M:%S %p"), u, ip, "login", "Success" if ok else "Failed", "7"]
                for t, u, ip, ok in ATTEMPTS])
FRENCH = _csv(["Date", "Heure", "Utilisateur", "Adresse IP", "Type d'événement", "Résultat"],
              [[t.strftime("%d/%m/%Y"), t.strftime("%H:%M:%S"), u, ip, "Connexion", "Réussie" if ok else "Échec"]
               for t, u, ip, ok in ATTEMPTS], ";")
NESTED = json.dumps([{"when": int(t.timestamp()), "actor": {"account": u}, "origin": ip, "what": "login",
                      "ok": ok} for t, u, ip, ok in ATTEMPTS])


def _excel(header, rows, title=True):
    book = Workbook()
    sheet = book.active
    if title:
        sheet.append(["Activity report"])
        sheet.append([])
    sheet.append(header)
    for row in rows:
        sheet.append(row)
    out = BytesIO()
    book.save(out)
    return out.getvalue()


EXCEL = _excel(["When it happened (date)", "User Accounts", "Client IP", "Operation", "Outcome"],
               [[t.replace(tzinfo=None), u, ip, "login", "OK" if ok else "Denied"] for t, u, ip, ok in ATTEMPTS])


def _write(tmp_path, content, name="f.csv"):
    path = tmp_path / name
    path.write_bytes(content.encode() if isinstance(content, str) else content)
    return path


def _table(tmp_path, content, fmt="auto"):
    return read_table(_write(tmp_path, content), fmt, 16_384)


def _suggested(preview):
    return {c["name"]: c["suggestion"]["field"] for c in preview["columns"] if c["suggestion"]}


# --- units -------------------------------------------------------------------------------------------


def test_fields_come_from_the_importer(monkeypatch):
    listed = mapping.fields()
    assert [f["name"] for f in listed if f["required"]] == ["ts"]
    assert {f["name"] for f in listed} == set(ALIASES)
    # A field added to the importer later shows up without any change to the mapping.
    monkeypatch.setitem(ALIASES, "risk_level", ("risk_level",))
    assert mapping.fields()[-1]["label"] == "Risk level"


def test_every_internal_name_is_understood_by_the_importer():
    assert all(field in names for field, names in ALIASES.items())


@pytest.mark.parametrize(("content", "expected"), [
    (ENGLISH, {"Event Timestamp": "ts", "Employee Name": "username", "IP Address": "src_ip", "Activity Type": "action",
               "Final Result": "outcome"}),
    (FRENCH, {"Date": "ts", "Utilisateur": "username", "Adresse IP": "src_ip", "Type d'événement": "action",
              "Résultat": "outcome"}),
    (EXCEL, {"When it happened (date)": "ts", "User Accounts": "username", "Client IP": "src_ip",
             "Operation": "action", "Outcome": "outcome"}),
])
def test_suggestions(tmp_path, content, expected):
    assert _suggested(suggest(_table(tmp_path, content), [])) == expected


def test_values_help_when_the_name_does_not(tmp_path):
    text = _csv(["time", "Workstation Address"], [["2026-11-10T03:00:00Z", "10.0.0.1"]] * 3)
    assert _suggested(suggest(_table(tmp_path, text), []))["Workstation Address"] == "src_ip"
    text = _csv(["c1", "c2", "Logins"], [["2026-11-10T03:00:00Z", "10.0.0.1", "4"]] * 3)
    preview = suggest(_table(tmp_path, text, "csv"), [])
    assert {c["name"]: c["suggestion"] and c["suggestion"]["source"] for c in preview["columns"]} == {
        "c1": "values", "c2": "values", "Logins": None}


def test_misleading_names_are_not_suggested(tmp_path):
    text = _csv(["timestamp", "response time", "Source Port", "Date of birth", "user", "event_id"],
                [["2026-11-10T03:00:00Z", "35", "51000", "1990-01-01", "amy", "4624"]] * 3)
    assert _suggested(suggest(_table(tmp_path, text), [])) == {"timestamp": "ts", "user": "username"}


def test_status_words_are_a_result_and_not_a_web_code(tmp_path):
    words = _csv(["time", "user", "status"], [["2026-11-10T03:00:00Z", "amy", "failed"]])
    codes = _csv(["time", "user", "status"], [["2026-11-10T03:00:00Z", "amy", "404"]])
    assert _suggested(suggest(_table(tmp_path, words), []))["status"] == "outcome"
    assert _suggested(suggest(_table(tmp_path, codes), []))["status"] == "status_code"


def test_secrets_are_not_shown(tmp_path):
    text = _csv(["time", "user", "Password", "note"], [["2026-11-10T03:00:00Z", "amy", "hunter2", "token=abc123"]])
    preview = suggest(_table(tmp_path, text), [])
    assert "hunter2" not in json.dumps(preview) and "abc123" not in json.dumps(preview)
    assert next(c for c in preview["columns"] if c["name"] == "Password")["sensitive"]


def test_repeated_and_blank_headers_stay_apart(tmp_path):
    assert unique_headers(["User", "User", "", "User (2)"]) == ["User", "User (2)", "Column 3", "User (2) (2)"]
    path = _write(tmp_path, "time,User,User\n2026-11-10T03:00:00Z,amy,bob\n")
    adapt = Adapter({"columns": {"time": "ts", "User": "username"}})
    assert next(parse_file(path, "csv", TZ, NOW, 1000, adapt))[1].username == "amy"


def test_windows_encoding(tmp_path):
    table = _table(tmp_path, FRENCH.encode("cp1252"))
    assert "Résultat" in table.columns


@pytest.mark.parametrize(("columns", "message"), [
    ({"user": "username"}, "Choose the column for: Date and time"),
    ({"time": "ts"}, "at least one of"),
    ({"time": "ts", "user": "username", "ip": "username"}, "both set to Account"),
    ({"time": "ts", "user": "password_hash"}, "not a field"),
    ({"time": "ts", "ghost": "username"}, "no column named"),
    ({"user": "ts", "ip": "src_ip"}, "not dates"),
    ({"time": "ts", "user": "src_ip"}, "not IP addresses"),
])
def test_unusable_mappings(tmp_path, columns, message):
    table = _table(tmp_path, _csv(["time", "user", "ip"], [["2026-11-10T03:00:00Z", "amy", "10.0.0.1"]]))
    with pytest.raises(MappingError, match=message):
        check(table, columns)


def test_line_logs_have_nothing_to_map(tmp_path):
    line = "Nov 30 10:00:00 h sshd[1]: Failed password for a from 192.0.2.1 port 1 ssh2\n"
    assert _table(tmp_path, line) is None


@pytest.mark.parametrize(("content", "message"), [
    ("", "empty"),
    ("When,Who\n", "no records"),
    ("2026-11-10T03:00:00Z,amy\n2026-11-10T03:00:01Z,bob\n", "first row looks like data"),
    ("hello\nworld\n", "Could not recognize"),
    (b"\xd0\xcf\x11\xe0" + b"\x01" * 600, "Old .xls"),
    (_excel(["only"], []), "no visible sheet"),
])
def test_unusable_files(tmp_path, content, message):
    with pytest.raises(FileError, match=message):
        _table(tmp_path, content)


def test_oversized_and_damaged_workbooks(tmp_path, monkeypatch):
    monkeypatch.setattr("app.ingestion.excel.MAX_UNPACKED", 100)
    with pytest.raises(FileError, match="too large"):
        _table(tmp_path, EXCEL)
    monkeypatch.undo()
    out = BytesIO()
    with zipfile.ZipFile(out, "w") as archive:
        archive.writestr("xl/workbook.xml", "<not-a-workbook")
    with pytest.raises(FileError, match="damaged"):
        _table(tmp_path, out.getvalue())


@pytest.mark.parametrize(("text", "order", "expected"), [
    ("30/11/2026 14:05", None, "2026-11-30T14:05:00"),
    ("11/30/2026 2:05:09 PM", "month", "2026-11-30T14:05:09"),
    ("5.4.26 00:01:02", "day", "2026-04-05T00:01:02"),
    ("2026/11/30 12:05 am", None, "2026-11-30T00:05:00"),
    ("03-04-2026 10:00:00.5 UTC", "day", "2026-04-03T10:00:00.500000+00:00"),
    ("2026-11-30T10:00:00Z", None, "2026-11-30T10:00:00+00:00"),
    ("1796032800", None, "1796032800"),
    ("yesterday", None, "yesterday"),
])
def test_dates(text, order, expected):
    assert mapping.read_date(text, order) == expected


def test_ambiguous_dates_are_a_question(tmp_path):
    table = _table(tmp_path, _csv(["time", "user"], [["03/04/2026 10:00", "amy"]]), "csv")
    assert suggest(table, [])["columns"][0]["date_order"] == "ambiguous"
    columns = {"time": "ts", "user": "username"}
    assert check(table, columns)["date_order"] == "day"
    assert check(table, columns, "month")["date_order"] == "month"


def test_values_are_normalized():
    adapt = Adapter({"columns": {"w": "ts", "a": "action", "r": "outcome", "d": "session_seconds", "p": "dst_port",
                                 "i": "src_ip"}})
    base = {"w": "2026-11-10T03:00:00Z", "i": "N/A"}
    e = from_mapping(adapt(base | {"a": "Échec de connexion"}), TZ, NOW)
    assert (e.category, e.action, e.outcome, e.src_ip, e.message) == (
        "authentication", "login", "failure", None, "Échec de connexion")
    e = from_mapping(adapt(base | {"a": "Déconnexion", "r": "Succès", "d": "01:00:05"}), TZ, NOW)
    assert (e.action, e.outcome, e.session_seconds) == ("logout", "success", 3605)
    e = from_mapping(adapt(base | {"a": "Connexion", "r": "Non autorisé", "p": "443"}), TZ, NOW)
    assert (e.category, e.outcome) == ("firewall", "failure")


def test_spreadsheets_without_a_mapping_still_import(tmp_path):
    path = _write(tmp_path, _excel(["timestamp", "user", "ip"], [["2026-11-10T03:00:00Z", "amy", "10.0.0.1"]]))
    assert detect_format(path) == "excel"
    assert next(parse_file(path, "excel", TZ, NOW, 1000))[1].username == "amy"


def test_a_renamed_sample_gives_identical_events():
    """Every column of a real sample under another name: same fields, same duplicate detection."""
    source = Path(__file__).parents[2] / "samples" / "sso_logins.csv"
    header, rest = source.read_text(encoding="utf-8").split("\n", 1)
    names = header.strip().split(",")
    with TemporaryDirectory() as folder:
        path = _write(Path(folder), ",".join(f"Company column {i}" for i in range(len(names))) + "\n" + rest)
        lookup = {alias: field for field, aliases in ALIASES.items() for alias in aliases}
        adapt = Adapter({"columns": {f"Company column {i}": lookup[n] for i, n in enumerate(names)}})
        ours, theirs = Fingerprinter(), Fingerprinter()
        original = [ours(e) for _, e, _ in parse_file(source, "csv", TZ, FUTURE, 1000)]
        assert [theirs(e) for _, e, _ in parse_file(path, "csv", TZ, FUTURE, 1000, adapt)] == original
        assert len(original) == 261


# --- whole workflow ----------------------------------------------------------------------------------


def _preview(account, content, name="f.csv", expect=200, **form):
    data = content.encode() if isinstance(content, str) else content
    return account.call("POST", f"{account.ws}/ingestions/preview", expect, files={"file": (name, data)}, data=form)


def _facts(account, job):
    """What storage and detection made of a file."""
    events = account.call("GET", f"{account.ws}/events?page_size=200&ingestion_id={job['id']}")["items"]
    keys = ("ts", "category", "action", "outcome", "src_ip", "username")
    found = account.call("GET", f"{account.ws}/findings")["items"]
    people = account.call("GET", f"{account.ws}/overview?days=0")["accounts"]
    return (sorted(tuple(e[k] for k in keys) for e in events),
            sorted((f["title"], f["description"], f["severity"], f["event_count"]) for f in found),
            [(p["username"], p["failed"], p["succeeded"], p["entered_after_failures"]["failures"]) for p in people])


@pytest.fixture
def expected(outsider):
    facts = _facts(outsider, outsider.upload(OWN, "own.csv"))
    assert len(facts[0]) == 13 and facts[1] and facts[2] == [("root", 12, 1, 12)]
    return facts


@pytest.mark.parametrize(("name", "content", "extra", "by_hand"), [
    ("english.csv", ENGLISH, {"date_order": "month"}, {}),  # 11/10 can be read both ways
    ("french.csv", FRENCH, {"time_column": "Heure"}, {}),
    ("book.xlsx", EXCEL, {}, {}),
    ("nested.json", NESTED, {}, {"when": "ts", "actor_account": "username", "origin": "src_ip", "what": "action",
                                 "ok": "outcome"}),
])
def test_detection_does_not_depend_on_the_source(admin, expected, name, content, extra, by_hand):
    columns = {c["name"]: None for c in _preview(admin, content, name)["columns"]}
    columns |= by_hand or _suggested(_preview(admin, content, name))
    job = admin.upload(content, name, mapping=json.dumps({"columns": columns} | extra))
    assert (job["status"], job["accepted"], job["invalid"]) == ("completed", 13, 0), job
    assert job["report"]["mapping"]["columns"] == {c: f for c, f in columns.items() if f}
    assert _facts(admin, job) == expected


def test_mappings_are_remembered_per_organization(admin, outsider, analyst):
    columns = {"Event Timestamp": "ts", "Employee Name": "username", "Activity Type": "message"}
    admin.upload(ENGLISH, "a.csv", mapping=json.dumps({"columns": columns}), remember="true")
    analyst.ws = admin.ws
    seen = _preview(analyst, ENGLISH)
    assert seen["saved"] and _suggested(seen) == columns, "columns left out before stay left out"
    more = ENGLISH.replace('"Badge"', '"Badge Number"')
    assert _suggested(_preview(admin, more)) == columns | {"IP Address": "src_ip", "Final Result": "outcome"}
    assert not _preview(outsider, ENGLISH)["saved"]
    # Changing other organization settings must not drop the mappings, and they are not exposed there.
    changed = admin.call("PATCH", admin.org, json={"settings": {"alert_min_severity": "high", "alert_min_findings": 2}})
    assert set(changed["settings"]) == {"alert_min_severity", "alert_min_findings"}
    assert _preview(admin, ENGLISH)["saved"]


def test_preview_stores_nothing_and_rejects_bad_input(admin, outsider):
    from app.core.config import get_settings

    _preview(admin, ENGLISH)
    assert admin.call("GET", f"{admin.ws}/ingestions")["total"] == 0
    assert _preview(admin, "Nov 30 10:00:00 h sshd[1]: Failed password for a from 192.0.2.1 port 1 ssh2\n",
                    "a.log") == {"structured": False}
    for content, name, code in (("", "a.csv", 422), ("a,b\n", "a.csv", 422), ("x", "a.exe", 415)):
        _preview(admin, content, name, code)
    outsider.call("POST", f"{admin.ws}/ingestions/preview", 404, files={"file": ("a.csv", ENGLISH.encode())})
    for bad in ("{", "[]", '{"columns": {"Employee Name": "username"}}', '{"columns": {}, "extra": 1}'):
        admin.upload(ENGLISH, "a.csv", 422, mapping=bad)
    admin.upload("Nov 30 10:00:00 h sshd[1]: x\n", "a.log", 422, mapping='{"columns": {"a": "ts"}}')
    assert admin.call("GET", f"{admin.ws}/ingestions")["total"] == 0
    assert not list(get_settings().upload_dir.glob("*.upload")), "no upload is left on disk"
