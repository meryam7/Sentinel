"""Turns loosely structured records into one normalized event shape."""
import hashlib
import ipaddress
import re
from dataclasses import asdict, dataclass
from datetime import UTC, datetime, timedelta
from zoneinfo import ZoneInfo

CATEGORIES = ("authentication", "web", "firewall", "application", "system")


class RecordError(ValueError):
    """The record cannot become an event. The message is shown in the ingestion report."""


@dataclass(slots=True)
class ParsedEvent:
    ts: datetime
    category: str
    action: str
    outcome: str = "unknown"
    src_ip: str | None = None
    dst_ip: str | None = None
    dst_port: int | None = None
    username: str | None = None
    host: str | None = None
    method: str | None = None
    path: str | None = None
    status_code: int | None = None
    bytes: int | None = None
    user_agent: str | None = None
    country: str | None = None
    session_seconds: float | None = None
    message: str | None = None
    event_id: str | None = None  # identifier assigned by the log source; not stored

    def row(self) -> dict:
        d = asdict(self)
        d.pop("event_id")
        return d


# --- redaction -------------------------------------------------------------------------------------

_SECRET_KV = re.compile(
    r"(?i)\b(pass(?:word|wd)?|secret|token|api[_-]?key|access[_-]?token|authorization|session(?:id)?|jwt)"
    r"(\"?\s*[=:]\s*\"?)((?:bearer|basic)\s+)?([^\s\"'&,;]+)"
)


def redact(text: str) -> str:
    """Masks credential-looking values before anything is stored."""
    return _SECRET_KV.sub(lambda m: f"{m[1]}{m[2]}[redacted]", text)


def clean(value: object, limit: int) -> str | None:
    if value is None:
        return None
    # Control characters could forge lines in exports; PostgreSQL also rejects NUL.
    text = "".join(c if c.isprintable() else " " for c in str(value)).strip()
    return text[:limit] if text and text != "-" else None


# --- field parsing ---------------------------------------------------------------------------------

_IP_CANDIDATE = re.compile(
    r"(?<![\w.:])(?:\d{1,3}(?:\.\d{1,3}){3}|[0-9A-Fa-f]{0,4}(?::[0-9A-Fa-f]{0,4}){2,7})(?![\w:])"
)


def parse_ip(value: object) -> str | None:
    """Canonical form of an address. Accepts '1.2.3.4:55' and '[::1]:80'."""
    text = clean(value, 100)
    if not text:
        return None
    if text.startswith("["):
        text = text[1:].split("]", 1)[0]
    elif text.count(":") == 1:
        text = text.split(":", 1)[0]
    try:
        ip = ipaddress.ip_address(text)
    except ValueError:
        return None
    mapped = getattr(ip, "ipv4_mapped", None)
    return str(mapped or ip)


def extract_ip(text: str) -> str | None:
    for match in _IP_CANDIDATE.finditer(text):
        if ip := parse_ip(match.group()):
            return ip
    return None


_FORMATS = (
    "%d/%b/%Y:%H:%M:%S %z",
    "%Y-%m-%d %H:%M:%S,%f",
    "%Y/%m/%d %H:%M:%S",
    "%d/%m/%Y %H:%M:%S",
    "%a, %d %b %Y %H:%M:%S %z",
)
_EARLIEST = datetime(2000, 1, 1, tzinfo=UTC)


def parse_timestamp(value: object, tz: ZoneInfo, now: datetime) -> datetime:
    """Returns UTC. Values without an offset are read in the timezone chosen at upload."""
    text = str(value).strip() if value is not None else ""
    if not text:
        raise RecordError("missing timestamp")
    parsed = None
    if re.fullmatch(r"\d{10}(\.\d+)?|\d{13}|\d{16}|\d{19}", text):
        number = float(text)
        digits = len(text.split(".")[0])
        parsed = datetime.fromtimestamp(number / 10 ** (digits - 10), UTC)
    else:
        try:
            parsed = datetime.fromisoformat(text)
        except ValueError:
            for fmt in _FORMATS:
                try:
                    parsed = datetime.strptime(text, fmt)
                    break
                except ValueError:
                    continue
    if parsed is None:
        raise RecordError("unrecognized timestamp")
    return check_range(parsed if parsed.tzinfo else parsed.replace(tzinfo=tz), now)


def parse_syslog_timestamp(text: str, tz: ZoneInfo, now: datetime) -> datetime:
    """RFC 3164 stamps carry no year: use the latest year that does not put the event in the future."""
    local_now = now.astimezone(tz)
    # Leap year first so that 29 February parses; the real year is applied below.
    try:
        base = datetime.strptime("2000 " + " ".join(text.split()), "%Y %b %d %H:%M:%S")
    except ValueError as exc:
        raise RecordError("unrecognized timestamp") from exc
    for year in range(local_now.year + 1, local_now.year - 5, -1):
        try:
            candidate = base.replace(year=year, tzinfo=tz)
        except ValueError:
            continue
        if candidate <= local_now + timedelta(days=1):
            return check_range(candidate, now)
    raise RecordError("unrecognized timestamp")


def check_range(value: datetime, now: datetime) -> datetime:
    try:
        value = value.astimezone(UTC)
    except OverflowError as exc:
        raise RecordError("timestamp out of range") from exc
    if value < _EARLIEST or value > now + timedelta(days=1):
        raise RecordError("timestamp out of range")
    return value


def parse_int(value: object, low: int, high: int) -> int | None:
    try:
        number = int(float(str(value)))
    except (ValueError, OverflowError):
        return None
    return number if low <= number <= high else None


def parse_float(value: object) -> float | None:
    try:
        number = float(str(value))
    except ValueError:
        return None
    return number if 0 <= number < 1e9 else None


def http_outcome(status: int | None) -> str:
    if status is None:
        return "unknown"
    return "failure" if status >= 400 else "success"


# --- categorization --------------------------------------------------------------------------------

_FAIL = re.compile(r"(?i)\b(fail\w*|denied|deny|invalid|reject\w*|block\w*|drop\w*|unauthori[sz]ed|error|refused)\b")
_OK = re.compile(r"(?i)\b(success\w*|succeeded|accept\w*|allow\w*|granted|ok|pass(?:ed)?|permit\w*)\b")
_AUTH = re.compile(
    r"(?i)\b(log[ _-]?(?:in|on|out|off)s?\b|logged (?:in|out)|sign[ _-]?in|auth\w*|sshd?"
    r"|password|session (?:opened|closed)|mfa|sudo)\b"
)
_FW = re.compile(r"(?i)\b(firewall|iptables|ufw|packet|drop(?:ped)?|port[ _-]?scan)\b")


def infer_outcome(text: str | None) -> str:
    text = (text or "").replace("_", " ")
    if _FAIL.search(text):
        return "failure"
    if _OK.search(text):
        return "success"
    return "unknown"


def infer_category(text: str, *, has_http: bool, has_port: bool) -> str:
    text = text.replace("_", " ")
    if _AUTH.search(text):
        return "authentication"
    if has_http:
        return "web"
    if _FW.search(text) or has_port:
        return "firewall"
    return "application"


# --- structured records (CSV and JSON) ---------------------------------------------------------------

ALIASES: dict[str, tuple[str, ...]] = {
    "ts": ("timestamp", "@timestamp", "time", "datetime", "date", "ts", "event_time", "eventtime", "created_at"),
    "category": ("category", "event_category", "source_type", "log_type"),
    "action": ("action", "event", "event_type", "event_name", "type", "activity"),
    "outcome": ("outcome", "result", "success"),
    "src_ip": ("src_ip", "source_ip", "ip", "client_ip", "remote_addr", "ip_address", "src", "srcip",
               "sourceip", "remote_ip", "source_address", "client"),
    "dst_ip": ("dst_ip", "destination_ip", "dst", "dstip", "dest_ip", "server_ip"),
    "dst_port": ("dst_port", "destination_port", "dport", "dest_port", "port"),
    "username": ("username", "user", "user_name", "account", "login", "user_id", "userid"),
    "host": ("host", "hostname", "server", "device", "computer"),
    "method": ("method", "http_method", "request_method", "verb"),
    "path": ("path", "url", "uri", "request_uri", "endpoint", "resource"),
    "status_code": ("status_code", "http_status", "response_code", "status", "code"),
    "bytes": ("bytes", "bytes_sent", "size", "body_bytes_sent", "response_size"),
    "user_agent": ("user_agent", "useragent", "http_user_agent", "agent"),
    "country": ("country", "country_code", "geo_country", "src_country"),
    "session_seconds": ("session_seconds", "session_duration", "duration", "duration_seconds"),
    "message": ("message", "msg", "description", "log", "detail"),
    "event_id": ("event_id", "eventid", "uuid", "record_id", "log_id"),
}
_LOOKUP = {alias: field for field, names in ALIASES.items() for alias in names}
_PRIORITY = {alias: i for names in ALIASES.values() for i, alias in enumerate(names)}


def map_fields(record: dict) -> dict:
    """Maps source column names to our fields; earlier aliases win when several are present."""
    chosen: dict[str, tuple[int, object]] = {}
    for key, value in record.items():
        if key is None or value is None or value == "":
            continue
        name = re.sub(r"[\s.\-]+", "_", str(key).strip().lower())
        field = _LOOKUP.get(name)
        if field and (field not in chosen or _PRIORITY[name] < chosen[field][0]):
            chosen[field] = (_PRIORITY[name], value)
    return {field: value for field, (_, value) in chosen.items()}


def from_mapping(record: dict, tz: ZoneInfo, now: datetime) -> ParsedEvent:
    f = map_fields(record)
    stamp = parse_timestamp(f.get("ts"), tz, now)

    raw_ip = clean(f.get("src_ip"), 100)
    src_ip = parse_ip(raw_ip)
    if raw_ip and not src_ip:
        raise RecordError("invalid source IP address")

    action = clean(f.get("action"), 60)
    message = clean(redact(str(f["message"])), 2000) if "message" in f else None
    if not src_ip and message:
        src_ip = extract_ip(message)
    path = clean(redact(str(f["path"])), 1024) if "path" in f else None
    username = clean(f.get("username"), 120)
    if not any((action, message, path, src_ip, username)):
        raise RecordError("no recognizable fields besides the timestamp")

    status_text = clean(f.get("status_code"), 40)
    status = parse_int(status_text, 100, 599) if status_text else None
    method = clean(f.get("method"), 10)
    port = parse_int(f.get("dst_port"), 0, 65535) if "dst_port" in f else None

    outcome_text = str(f.get("outcome", "")).strip().lower()
    if outcome_text in ("true", "1", "yes"):
        outcome = "success"
    elif outcome_text in ("false", "0", "no"):
        outcome = "failure"
    else:
        outcome = infer_outcome(outcome_text)
    if outcome == "unknown" and status:
        outcome = http_outcome(status)
    if outcome == "unknown":
        # "status" may hold words such as "failed" rather than an HTTP code.
        outcome = infer_outcome(" ".join(t for t in (None if status else status_text, action, message) if t))

    category = str(f.get("category", "")).strip().lower()
    category = {"auth": "authentication", "http": "web", "access": "web", "network": "firewall",
                "app": "application"}.get(category, category)
    if category not in CATEGORIES:
        category = infer_category(
            " ".join(t for t in (action, message) if t),
            has_http=bool(path or method),
            has_port=port is not None,
        )
    country = clean(f.get("country"), 10)
    return ParsedEvent(
        ts=stamp,
        category=category,
        action=(action or f"{category}_event").lower().replace(" ", "_"),
        outcome=outcome,
        src_ip=src_ip,
        dst_ip=parse_ip(f.get("dst_ip")),
        dst_port=port,
        username=username,
        host=clean(f.get("host"), 255),
        method=method.upper() if method else None,
        path=path,
        status_code=status,
        bytes=parse_int(f.get("bytes"), 0, 2**62) if "bytes" in f else None,
        user_agent=clean(f.get("user_agent"), 400),
        country=country.upper() if country and re.fullmatch(r"[A-Za-z]{2}", country) else None,
        session_seconds=parse_float(f.get("session_seconds")) if "session_seconds" in f else None,
        message=message,
        event_id=clean(f.get("event_id"), 200),
    )


# --- duplicate detection ---------------------------------------------------------------------------


class Fingerprinter:
    """Stable identity for an event, so importing the same data twice adds nothing.

    Many logs have one-second resolution, where two identical lines are normally two real events (a
    burst of requests, for example). Those get an ordinal: re-importing the file reproduces the same
    ordinals. A source-assigned id or a sub-second timestamp is precise enough to treat repeats as
    duplicates.
    """

    def __init__(self) -> None:
        self._seen: dict[str, int] = {}

    def __call__(self, e: ParsedEvent) -> str:
        if e.event_id:
            return hashlib.sha256(f"id\x1f{e.event_id}\x1f{e.ts.isoformat()}".encode()).hexdigest()
        base = hashlib.sha256("\x1f".join(str(v) for v in e.row().values()).encode()).hexdigest()
        if e.ts.microsecond:
            return base
        ordinal = self._seen.get(base, 0)
        self._seen[base] = ordinal + 1
        return base if ordinal == 0 else hashlib.sha256(f"{base}\x1f{ordinal}".encode()).hexdigest()
