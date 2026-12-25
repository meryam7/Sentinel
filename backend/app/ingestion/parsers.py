"""Format detection and line parsers. Uploaded content is only ever read as text."""
import codecs
import csv
import json
import re
from collections.abc import Callable, Iterator
from datetime import datetime
from pathlib import Path
from zoneinfo import ZoneInfo

from app.ingestion import excel
from app.ingestion.normalize import (
    ALIASES,
    ParsedEvent,
    RecordError,
    clean,
    extract_ip,
    from_mapping,
    http_outcome,
    infer_category,
    infer_outcome,
    parse_float,
    parse_int,
    parse_ip,
    parse_syslog_timestamp,
    parse_timestamp,
    redact,
)

STRUCTURED = ("csv", "json", "excel")  # formats whose records have named columns
FORMATS = ("csv", "json", "excel", "access", "auth", "firewall", "application")
EXTENSIONS = {".csv", ".json", ".jsonl", ".ndjson", ".log", ".txt", ".xlsx"}
MAX_COLUMNS = 200

# (line number, event or None, reason or None)
Result = tuple[int, ParsedEvent | None, str | None]
# (line number, raw record or None, reason or None)
Record = tuple[int, dict | None, str | None]


class FileError(ValueError):
    """The whole file is unusable."""


ACCESS = re.compile(
    r'^(?P<ip>\S+) \S+ (?P<user>\S+) \[(?P<ts>[^\]]+)\] "(?P<req>(?:[^"\\]|\\.)*)" '
    r'(?P<status>\d{3}) (?P<bytes>\d+|-)(?: "(?:[^"\\]|\\.)*" "(?P<ua>(?:[^"\\]|\\.)*)")?'
)
SYSLOG = re.compile(
    r"^(?:<\d{1,3}>)?(?P<ts>[A-Z][a-z]{2}\s+\d{1,2} \d{2}:\d{2}:\d{2}|\d{4}-\d{2}-\d{2}T\S+) "
    r"(?P<host>\S+) (?P<prog>[^\s:\[]+)(?:\[(?P<pid>\d+)\])?: (?P<msg>.*)$"
)
APPLICATION = re.compile(
    r"^\[?(?P<ts>\d{4}[-/]\d{2}[-/]\d{2}[T ]\d{2}:\d{2}:\d{2}(?:[.,]\d+)?(?:Z|[+-]\d{2}:?\d{2})?)\]?\s+"
    r"\[?(?P<level>TRACE|DEBUG|INFO|NOTICE|WARN(?:ING)?|ERROR|CRITICAL|FATAL)\]?:?\s+(?P<msg>.*)$",
    re.I,
)
KEY_VALUE = re.compile(r'(\w+)=(?:"([^"]*)"|(\S+))')

SSH_FAIL = re.compile(r"^Failed (?P<how>\S+) for (?:invalid user )?(?P<user>.*?) from (?P<ip>\S+) port \d+")
SSH_OK = re.compile(r"^Accepted (?P<how>\S+) for (?P<user>.*?) from (?P<ip>\S+) port \d+")
SSH_INVALID = re.compile(r"^Invalid user (?P<user>.*?) from (?P<ip>\S+)")
PAM_FAIL = re.compile(r"authentication failure;.*?rhost=(?P<ip>\S*)(?:\s+user=(?P<user>\S+))?")
SESSION = re.compile(r"session (?P<state>opened|closed) for user (?P<user>[^\s(]+)")


def _syslog_ts(text: str, tz: ZoneInfo, now: datetime) -> datetime:
    return parse_timestamp(text, tz, now) if text[0].isdigit() else parse_syslog_timestamp(text, tz, now)


def parse_access(line: str, tz: ZoneInfo, now: datetime) -> ParsedEvent:
    m = ACCESS.match(line)
    if not m:
        raise RecordError("not a common or combined access log line")
    ip = parse_ip(m["ip"])
    if not ip:
        raise RecordError("invalid source IP address")
    parts = m["req"].split(" ")
    well_formed = len(parts) >= 2 and parts[0].isalpha() and len(parts[0]) <= 10
    status = int(m["status"])
    return ParsedEvent(
        ts=parse_timestamp(m["ts"], tz, now),
        category="web",
        action="http_request" if well_formed else "malformed_request",
        outcome=http_outcome(status),
        src_ip=ip,
        username=clean(m["user"], 120),
        method=parts[0].upper() if well_formed else None,
        path=clean(redact(parts[1] if well_formed else m["req"]), 1024),
        status_code=status,
        bytes=parse_int(m["bytes"], 0, 2**62),
        user_agent=clean(m["ua"], 400),
    )


def parse_auth(line: str, tz: ZoneInfo, now: datetime) -> ParsedEvent:
    m = SYSLOG.match(line)
    if not m:
        raise RecordError("not a syslog line")
    msg = m["msg"]
    event = ParsedEvent(
        ts=_syslog_ts(m["ts"], tz, now),
        category="system",
        action=f"{m['prog']}_message".lower()[:60],
        host=clean(m["host"], 255),
        message=clean(redact(msg), 2000),
    )
    if hit := SSH_FAIL.match(msg):
        event.category, event.action, event.outcome = "authentication", "login", "failure"
    elif hit := SSH_OK.match(msg):
        event.category, event.action, event.outcome = "authentication", "login", "success"
    elif hit := SSH_INVALID.match(msg):
        # sshd also logs "Failed password" for the same attempt, so this is not counted as a login.
        event.category, event.action = "authentication", "invalid_user"
    elif hit := PAM_FAIL.search(msg):
        event.category, event.action = "authentication", "pam_failure"
    elif hit := SESSION.search(msg):
        event.category, event.action = "authentication", f"session_{hit['state']}"
        event.outcome = "success"
    groups = hit.groupdict() if hit else {}
    event.username = clean(groups.get("user"), 120)
    event.src_ip = parse_ip(groups.get("ip")) or extract_ip(msg)
    return event


def parse_firewall(line: str, tz: ZoneInfo, now: datetime) -> ParsedEvent:
    m = SYSLOG.match(line)
    fields = {k.upper(): (quoted or bare) for k, quoted, bare in KEY_VALUE.findall(line)}
    if not m or "SRC" not in fields:
        raise RecordError("not a netfilter or UFW log line")
    src = parse_ip(fields["SRC"])
    if not src:
        raise RecordError("invalid source IP address")
    blocked = re.search(r"(?i)\b(block|drop|deny|reject)", m["msg"])
    allowed = re.search(r"(?i)\b(allow|accept)", m["msg"])
    return ParsedEvent(
        ts=_syslog_ts(m["ts"], tz, now),
        category="firewall",
        action="blocked" if blocked else "allowed" if allowed else "logged",
        outcome="failure" if blocked else "success" if allowed else "unknown",
        src_ip=src,
        dst_ip=parse_ip(fields.get("DST")),
        dst_port=parse_int(fields.get("DPT"), 0, 65535),
        host=clean(m["host"], 255),
        method=clean(fields.get("PROTO"), 10),
        bytes=parse_int(fields.get("LEN"), 0, 2**62),
        message=clean(m["msg"], 2000),
    )


def parse_application(line: str, tz: ZoneInfo, now: datetime) -> ParsedEvent:
    m = APPLICATION.match(line)
    if not m:
        raise RecordError("no timestamp and level at the start of the line")
    msg = m["msg"]
    kv = {k.lower(): (quoted or bare) for k, quoted, bare in KEY_VALUE.findall(msg)}
    ip = next((parse_ip(kv[k]) for k in ("ip", "src_ip", "client_ip", "remote_addr") if k in kv), None)
    category = infer_category(msg, has_http=False, has_port=False)
    level = m["level"].upper()
    outcome = infer_outcome(msg)
    if outcome == "unknown" and level in ("ERROR", "CRITICAL", "FATAL"):
        outcome = "failure"
    action = kv.get("event") or kv.get("action") or f"log_{level.lower()}"
    return ParsedEvent(
        ts=parse_timestamp(m["ts"], tz, now),
        category=category,
        action=clean(action, 60) or "log",
        outcome=outcome,
        src_ip=ip or extract_ip(msg),
        username=clean(kv.get("user") or kv.get("username"), 120),
        path=clean(redact(kv["path"]), 1024) if "path" in kv else None,
        session_seconds=parse_float(kv.get("duration") or kv.get("session_seconds")),
        message=clean(redact(msg), 2000),
    )


LINE_PARSERS = {
    "access": parse_access,
    "auth": parse_auth,
    "firewall": parse_firewall,
    "application": parse_application,
}


def validate_content(path: Path) -> None:
    """Rejects binary files whatever their extension says."""
    with path.open("rb") as fh:
        head = fh.read(65536)
    if not head.strip():
        raise FileError("The file is empty.")
    if excel.is_excel(path):
        return
    if head.startswith(b"\xd0\xcf\x11\xe0"):
        raise FileError("Old .xls and password-protected workbooks are not supported. Save the file as .xlsx or CSV.")
    if b"\x00" in head:
        raise FileError("The file is binary or UTF-16. Upload UTF-8 text.")
    control = sum(b < 32 and b not in (9, 10, 13, 27) for b in head)
    if control / len(head) > 0.01 or head.startswith((b"PK\x03\x04", b"\x1f\x8b", b"%PDF", b"MZ")):
        raise FileError("The file does not look like a text log.")


def detect_format(path: Path) -> str:
    if excel.is_excel(path):
        return "excel"
    with path.open(encoding="utf-8-sig", errors="replace") as fh:
        lines = [line for _, line in zip(range(60), iter(lambda: fh.readline(65536), ""), strict=False)]
    lines = [line.strip() for line in lines if line.strip()]
    if not lines:
        raise FileError("The file is empty.")
    if lines[0][0] in "[{" and not APPLICATION.match(lines[0]):
        return "json"
    scores = {
        "access": sum(bool(ACCESS.match(line)) for line in lines),
        "firewall": sum(bool(SYSLOG.match(line)) and " SRC=" in line for line in lines),
        "auth": sum(bool(SYSLOG.match(line)) and " SRC=" not in line for line in lines),
        "application": sum(bool(APPLICATION.match(line)) for line in lines),
    }
    best = max(scores, key=scores.get)
    if scores[best] >= max(1, len(lines) // 3):
        return best
    header = [re.sub(r"[\s.\-]+", "_", c.strip().lower()) for c in _split_header(lines[0])]
    if len(header) > 1 and any(c in ALIASES["ts"] for c in header):
        return "csv"
    raise FileError("Could not recognize the log format. Choose the format explicitly.")


def _dialect(header: str) -> str:
    return max(",;\t|", key=header.count)


def _split_header(line: str) -> list[str]:
    return next(csv.reader([line], delimiter=_dialect(line)), [])


def parse_file(path: Path, fmt: str, tz: ZoneInfo, now: datetime, max_line: int,
               adapt: Callable[[dict], dict] | None = None) -> Iterator[Result]:
    """Reads events. With `adapt`, each record is first translated from the source's columns to our field names."""
    if fmt in STRUCTURED:
        for number, record, reason in read_records(path, fmt, max_line, mapped=adapt is not None):
            if record is None:
                yield number, None, reason
            else:
                yield _attempt(number, from_mapping, adapt(record) if adapt else record, tz, now)
    elif fmt in LINE_PARSERS:
        yield from _parse_lines(path, LINE_PARSERS[fmt], tz, now, max_line)
    else:
        raise FileError("Unsupported format.")


def read_records(path: Path, fmt: str, max_line: int, mapped: bool) -> Iterator[Record]:
    """Raw records of a format that names its columns. `mapped` gives every column its own name."""
    if fmt == "csv":
        return _csv_records(path, max_line, mapped)
    return _json_records(path, max_line) if fmt == "json" else _excel_records(path)


def _attempt(number: int, fn, *args) -> Result:
    try:
        return number, fn(*args), None
    except RecordError as exc:
        return number, None, str(exc)


def _lines(path: Path, max_line: int) -> Iterator[tuple[int, str | None]]:
    """Reads bounded chunks so that a single enormous line cannot exhaust memory."""
    with path.open(encoding="utf-8-sig", errors="replace") as fh:
        number = 0
        while chunk := fh.readline(max_line + 1):
            number += 1
            if len(chunk) > max_line and not chunk.endswith("\n"):
                while (rest := fh.readline(max_line)) and not rest.endswith("\n"):
                    pass
                yield number, None
            elif chunk.strip():
                yield number, chunk.rstrip("\r\n")


def _parse_lines(path, parser, tz, now, max_line) -> Iterator[Result]:
    for number, line in _lines(path, max_line):
        if line is None:
            yield number, None, "line too long"
        else:
            yield _attempt(number, parser, line, tz, now)


def unique_headers(names: list[str]) -> list[str]:
    """Blank and repeated column names get distinct ones, so that no column hides another."""
    out: list[str] = []
    for i, raw in enumerate(names, 1):
        base = (clean(raw, 200) or f"Column {i}")
        name, n = base, 1
        while name in out:
            n += 1
            name = f"{base} ({n})"
        out.append(name)
    return out


def _encoding(path: Path) -> str:
    """Spreadsheet programs often save CSV in the Windows encoding, which would garble accented names."""
    decoder = codecs.getincrementaldecoder("utf-8")()
    try:
        with path.open("rb") as fh:
            while chunk := fh.read(1024 * 1024):
                decoder.decode(chunk)
        return "utf-8-sig"
    except UnicodeDecodeError:
        return "cp1252"


def _csv_records(path: Path, max_line: int, mapped: bool) -> Iterator[Record]:
    csv.field_size_limit(max_line)
    with path.open(encoding=_encoding(path) if mapped else "utf-8-sig", errors="replace", newline="") as fh:
        first = fh.readline(max_line)
        fh.seek(0)
        reader = csv.DictReader(fh, delimiter=_dialect(first))
        try:
            if not reader.fieldnames or len(reader.fieldnames) > MAX_COLUMNS:
                raise FileError("The CSV header row is missing or has too many columns.")
        except csv.Error as exc:
            raise FileError("The CSV header row could not be read.") from exc
        if mapped:
            reader.fieldnames = unique_headers(reader.fieldnames)
        while True:
            try:
                record = next(reader)
            except StopIteration:
                return
            except csv.Error:
                yield reader.line_num, None, "malformed CSV row"
                continue
            if None in record or None in record.values():
                yield reader.line_num, None, "wrong number of columns"
                continue
            yield reader.line_num, record, None


def _excel_records(path: Path) -> Iterator[Record]:
    try:
        rows = excel.rows(path)
        header = next(rows)[1]
        if len(header) > MAX_COLUMNS:
            raise FileError("The sheet has too many columns.")
        names = unique_headers(header)
        for number, values in rows:
            yield number, dict(zip(names, values, strict=True)), None
    except excel.ExcelError as exc:
        raise FileError(str(exc)) from exc


def _flatten(record: dict) -> dict:
    """One level of nesting becomes prefixed keys: {"source": {"ip": ..}} -> source_ip."""
    flat: dict = {}
    for key, value in record.items():
        if isinstance(value, dict):
            flat.update({f"{key}_{k}": v for k, v in value.items() if not isinstance(v, dict | list)})
        elif not isinstance(value, list):
            flat[key] = value
    return flat


def _json_record(number: int, value: object) -> Record:
    return (number, _flatten(value), None) if isinstance(value, dict) else (
        number, None, "record is not a JSON object")


def _json_records(path: Path, max_line: int) -> Iterator[Record]:
    text = path.read_text(encoding="utf-8-sig", errors="replace")
    try:
        document = json.loads(text)
    except (ValueError, RecursionError):
        document = None
    if document is not None:
        if isinstance(document, dict):
            nested = next((document[k] for k in ("events", "logs", "records", "data")
                           if isinstance(document.get(k), list)), None)
            document = nested if nested is not None else [document]
        if not isinstance(document, list):
            raise FileError("Expected a JSON array, an object with an events array, or JSON Lines.")
        for i, item in enumerate(document, 1):
            yield _json_record(i, item)
        return
    if text.lstrip().startswith("["):
        raise FileError("The JSON document is malformed.")
    for number, line in _lines(path, max_line):
        if line is None:
            yield number, None, "line too long"
            continue
        try:
            value = json.loads(line)
        except (ValueError, RecursionError):
            yield number, None, "malformed JSON"
            continue
        yield _json_record(number, value)
