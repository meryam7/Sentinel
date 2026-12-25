"""Translates a company's column names and value formats into the field names Sentinel already uses.

This runs before `from_mapping`, which then sees a record as if it had been written with our own names. Nothing
after it, neither storage nor detection, knows that a mapping existed.
"""
import hashlib
import re
import unicodedata
from dataclasses import dataclass
from datetime import UTC, datetime
from functools import lru_cache
from itertools import islice
from pathlib import Path
from zoneinfo import ZoneInfo

from app.ingestion.normalize import (
    ALIASES,
    RecordError,
    clean,
    infer_outcome,
    parse_float,
    parse_int,
    parse_ip,
    parse_timestamp,
    redact,
)
from app.ingestion.parsers import (
    LINE_PARSERS,
    FileError,
    detect_format,
    read_records,
    validate_content,
)

SAMPLE_ROWS = 200
MAX_SAVED = 50


class MappingError(ValueError):
    """The chosen mapping cannot be used. The message is shown to the person who uploads."""


# --- fields ------------------------------------------------------------------------------------------

REQUIRED = ("ts",)
# An event needs a date and at least one of these, as in `from_mapping`.
ANY_OF = ("username", "action", "src_ip", "message", "path")

# Wording for people. The list of fields itself comes from ALIASES: a field added there appears in the mapping
# window without a change here, under its own name.
_DESCRIPTIONS = {
    "ts": ("Date and time", "When it happened."),
    "username": ("Account", "Who did it: account, user or employee name."),
    "action": ("Action", "What was done, such as login or file download."),
    "outcome": ("Result", "Whether it succeeded or failed. Failed sign-ins are counted from this."),
    "src_ip": ("Source address", "The IP address the activity came from."),
    "message": ("Log text", "The full log line or a description."),
    "category": ("Category", "Kind of log: authentication, web, firewall, application or system."),
    "host": ("Device or server", "The machine that recorded the activity."),
    "dst_ip": ("Destination address", "The IP address that was contacted."),
    "dst_port": ("Destination port", "The network port that was contacted."),
    "path": ("Page or resource", "The web address, page or file that was requested."),
    "method": ("Web method", "GET, POST and so on."),
    "status_code": ("Web status code", "A number such as 200 or 404."),
    "bytes": ("Size in bytes", "How much data was sent."),
    "user_agent": ("Browser or program", "The user agent text."),
    "country": ("Country code", "Two letters, such as TN or FR."),
    "session_seconds": ("Session length", "In seconds, or as hours:minutes:seconds."),
    "event_id": ("Record number", "The unique id the source gave this record. Used to skip duplicates."),
}


def fields() -> list[dict]:
    names = [f for f in _DESCRIPTIONS if f in ALIASES] + [f for f in ALIASES if f not in _DESCRIPTIONS]
    return [{"name": f, "label": _DESCRIPTIONS.get(f, (f.replace("_", " ").capitalize(), ""))[0],
             "help": _DESCRIPTIONS.get(f, ("", ""))[1], "required": f in REQUIRED, "any_of": f in ANY_OF,
             # A value of the wrong type here makes the whole record unusable.
             "strict": f in ("ts", "src_ip")} for f in names]


# --- words -------------------------------------------------------------------------------------------


@lru_cache(maxsize=20_000)
def fold(text: str) -> str:
    """Lower case words without accents or punctuation: 'AdresseIP_Source' and 'adresse ip source' are equal."""
    text = re.sub(r"(?<=[a-z0-9])(?=[A-Z])", " ", text)
    text = "".join(c for c in unicodedata.normalize("NFKD", text) if not unicodedata.combining(c))
    return " ".join(re.sub(r"[\W_]+", " ", text.lower()).split())


def _words(text: str) -> frozenset[str]:
    # A plural s does not change what a column is.
    return frozenset(w[:-1] if len(w) > 3 and w.endswith("s") else w for w in fold(text).split())


def _phrases(text: str) -> tuple[frozenset[str], ...]:
    return tuple(_words(p) for p in text.split(","))


# Words that identify a field inside a longer name, in English, French, Spanish, German, Italian and Portuguese.
_HINTS = {field: _phrases(text) for field, text in {
    "ts": "timestamp,time stamp,time,date,datetime,when,heure,horodatage,fecha,hora,zeitstempel,datum,uhrzeit,"
          "data ora,data hora,التاريخ",
    "username": "user,username,account,employee,employee name,full name,utilisateur,compte,employe,identifiant,"
                "nom utilisateur,usuario,cuenta,empleado,benutzer,benutzername,konto,mitarbeiter,utente,"
                "conta,المستخدم,الحساب",
    "action": "activity type,action,activity,operation,event type,event name,evenement,activite,type evenement,accion,"
              "evento,actividad,aktion,ereignis,vorgang,azione,attivita,acao,atividade",
    "outcome": "outcome,result,resultat,statut,succeeded,resultado,estado,ergebnis,esito,risultato",
    "src_ip": "ip,ip address,source ip,source address,client ip,adresse ip,ip source,adresse source,direccion ip,"
              "ip origen,ip adresse,quell ip,indirizzo ip,endereco ip",
    "dst_ip": "destination ip,dest ip,target ip,destination address,destination ip address,ip destination,"
              "adresse ip destination,ip cible,ip destino,ziel ip,ip destinazione",
    "dst_port": "destination port,dest port,target port,port,port destination,puerto,porta",
    "host": "host name,server name,device name,computer name,machine,workstation,serveur,poste,appareil,servidor,"
            "equipo,rechner,gerat,dispositivo",
    "message": "message,description,details,log message,raw log,comment,commentaire,mensaje,descripcion,nachricht,"
               "beschreibung,messaggio,descrizione,mensagem,descricao",
    "category": "event category,log category,log source,categorie,categoria,kategorie",
    "path": "url,requested url,page,resource,chemin,ressource,ruta,pfad,percorso",
    "method": "http method,request method,methode http",
    "status_code": "http status,http code,status code,response code,code http",
    "bytes": "bytes sent,bytes,octets",
    "user_agent": "user agent,browser,navigateur,navegador",
    "country": "country,country code,pays,pais,land,paese",
    "session_seconds": "session length,session duration,duration,duree,duracion,dauer,durata,duracao",
    "event_id": "event id,record id,log id,record number,reference id",
}.items()}
# Clear only when they are the whole name.
_WHOLE = {_words(k): f for k, f in {"name": "username", "nom": "username", "nombre": "username", "event": "action",
                                    "status": "outcome", "log": "message", "port": "dst_port"}.items()}
# Looks like a known field but is something else.
_OTHER = _phrases("source port,src port,port source,birth,naissance,destination country,pays destination,"
                  "department name,company name,file name")
_SECRET = re.compile(
    r"(?i)pass(word|wd|phrase|code)|mot de passe|contrasena|passwort|\b(secret|token|pin|api key|otp|cvv)s?\b")

_SQUASHED = {re.sub(r"[\W_]+", "", alias): (field, rank) for field, names in ALIASES.items()
             for rank, alias in reversed(list(enumerate(names)))}

_FAILED = _phrases("echec,echoue,echouee,refuse,refusee,rejete,rejetee,bloque,bloquee,interdit,invalide,erreur,ko,"
                   "fallido,fallida,fallo,denegado,rechazado,bloqueado,fehlgeschlagen,abgelehnt,verweigert,fehler,gesperrt,"
                   "fallito,negato,rifiutato,falhou,falha,negado,recusado,unsuccessful,فشل")
_SUCCEEDED = _phrases("reussi,reussie,succes,autorise,autorisee,accepte,acceptee,exito,exitoso,correcto,permitido,"
                      "aceptado,erfolgreich,erfolg,erlaubt,riuscito,successo,consentito,sucesso,نجاح,ناجح")
_NOT = {"non", "no", "not", "nicht", "pas", "nao"}
_LOGIN = _phrases("connexion,ouverture session,inicio sesion,iniciar sesion,anmeldung,anmelden,einloggen,accesso,"
                  "inicio sessao,authentification,autenticacion,autenticazione,autenticacao,authentifizierung,"
                  "تسجيل الدخول")
_LOGOUT = _phrases("deconnexion,fermeture session,cierre sesion,cerrar sesion,abmeldung,abmelden,disconnessione,"
                   "fim sessao,تسجيل الخروج")
_CATEGORIES = {"authentification": "authentication", "autenticacion": "authentication",
               "authentifizierung": "authentication", "autenticazione": "authentication",
               "autenticacao": "authentication", "connexion": "authentication", "login": "authentication",
               "pare feu": "firewall", "reseau": "firewall", "cortafuegos": "firewall", "red": "firewall",
               "netzwerk": "firewall", "systeme": "system", "sistema": "system", "aplicacion": "application",
               "anwendung": "application", "applicazione": "application"}


def _has(text: str, phrases: tuple[frozenset[str], ...]) -> bool:
    words = _words(text)
    return any(p <= words for p in phrases)


@lru_cache(maxsize=20_000)
def outcome_of(text: str) -> str:
    """The existing English rules first, then the other languages."""
    known = infer_outcome(text)
    if known != "unknown":
        return known
    if _has(text, _FAILED):
        return "failure"
    if _has(text, _SUCCEEDED):
        return "failure" if _words(text) & _NOT else "success"
    return "unknown"


# --- values ------------------------------------------------------------------------------------------

_NUMERIC_DATE = re.compile(
    r"^(?P<a>\d{1,4})[/.\-](?P<b>\d{1,2})[/.\-](?P<c>\d{4}|\d{2})"
    r"(?:[ ,T]+(?P<h>\d{1,2}):(?P<m>\d{2})(?::(?P<s>\d{2})(?P<f>[.,]\d{1,6})?)?\s*(?P<ap>[AaPp]\.?[Mm]\.?)?"
    r"\s*(?P<tz>Z|UTC|GMT|[+-]\d{2}:?\d{2})?)?$")
_TIME = re.compile(r"^\d{1,2}:\d{2}(:\d{2}([.,]\d{1,6})?)?\s*([AaPp]\.?[Mm]\.?)?$")
_MIDNIGHT = re.compile(r"[T ]00:00(:00)?$")  # how spreadsheets write a date without a time
_CLOCK = re.compile(r"^(\d{1,4}):([0-5]\d):([0-5]\d)$")
_EMPTY = {"n/a", "na", "null", "none", "nil", "nan", "undefined"}
_TYPED = ("ts", "src_ip", "dst_ip", "dst_port", "status_code", "bytes", "country", "session_seconds", "outcome")


def read_date(text: str, order: str | None) -> str:
    """Rewrites dates such as 30/11/2026 2:05 PM as ISO. Everything else is left for the existing parser."""
    match = _NUMERIC_DATE.match(text)
    if not match:
        return text
    a, b, c = match["a"], match["b"], match["c"]
    if len(a) >= 3:
        year, month, day = a, b, c
        if len(a) == 3 or len(c) == 4:
            return text
    else:
        year = c if len(c) == 4 else f"20{c}"
        day, month = (b, a) if order == "month" else (a, b)
    hour = int(match["h"] or 0)
    if match["ap"]:
        if not 1 <= hour <= 12:
            return text
        hour = hour % 12 + (12 if match["ap"][0] in "Pp" else 0)
    zone = {"UTC": "+00:00", "GMT": "+00:00", "Z": "+00:00", None: ""}.get(match["tz"], match["tz"])
    fraction = f".{match['f'][1:]:0<6}" if match["f"] else ""
    return (f"{year}-{int(month):02d}-{int(day):02d}T{hour:02d}:{match['m'] or '00'}:{match['s'] or '00'}"
            f"{fraction}{zone}")


def _date_order(values: list[str]) -> str | None:
    """How day and month are ordered, 'ambiguous' when the values allow both, None when it does not matter."""
    pairs = [(int(m["a"]), int(m["b"])) for m in map(_NUMERIC_DATE.match, values) if m and len(m["a"]) < 3]
    if not pairs:
        return None
    if any(a > 12 for a, _ in pairs):
        return "day"
    return "month" if any(b > 12 for _, b in pairs) else "ambiguous"


def _seconds(text: str) -> str:
    match = _CLOCK.match(text)
    return str(int(match[1]) * 3600 + int(match[2]) * 60 + int(match[3])) if match else text


def _valid(field: str, text: str, order: str | None, now: datetime) -> bool:
    if text.lower() in _EMPTY:
        return True
    if field == "ts":
        try:
            parse_timestamp(read_date(text, order), ZoneInfo("UTC"), now)
            return True
        except RecordError:
            return False
    if field in ("src_ip", "dst_ip"):
        return parse_ip(text) is not None
    if field == "outcome":
        return text.lower() in ("true", "false", "1", "0", "yes", "no") or outcome_of(text) != "unknown"
    if field == "country":
        return re.fullmatch(r"[A-Za-z]{2}", text) is not None
    if field == "session_seconds":
        return parse_float(_seconds(text)) is not None
    low, high = {"dst_port": (0, 65535), "status_code": (100, 599)}.get(field, (0, 2**62))
    return parse_int(text, low, high) is not None


class Adapter:
    """Turns one source record into a record with our own field names."""

    def __init__(self, mapping: dict) -> None:
        self._columns = [(column, field) for column, field in mapping["columns"].items() if field]
        self._order = mapping.get("date_order")
        self._time = mapping.get("time_column")

    def __call__(self, record: dict) -> dict:
        out = {}
        for column, field in self._columns:
            value = record.get(column)
            text = "" if value is None else str(value).strip()
            if text and not (field in _TYPED and text.lower() in _EMPTY):
                out[field] = text
        if "ts" in out:
            stamp = out["ts"]
            if self._time and (time := str(record.get(self._time) or "").strip()):
                stamp = f"{_MIDNIGHT.sub('', stamp)} {time}"
            out["ts"] = read_date(stamp, self._order)
        if "session_seconds" in out:
            out["session_seconds"] = _seconds(out["session_seconds"])
        if "category" in out:
            out["category"] = _CATEGORIES.get(fold(out["category"]), out["category"])
        self._translate(out)
        return out

    @staticmethod
    def _translate(out: dict) -> None:
        """Gives actions and results in other languages the words that the detection rules look for."""
        action, outcome = out.get("action", ""), out.get("outcome", "")
        if outcome.lower() not in ("true", "false", "1", "0", "yes", "no", ""):
            known = outcome_of(outcome)
            if known != "unknown":
                out["outcome"] = known
        word = "logout" if _has(action, _LOGOUT) else "login" if _has(action, _LOGIN) else None
        # Firewall logs also speak of a "connexion", so a port rules out a sign-in.
        if word and "dst_port" not in out:
            out["action"] = word
            out.setdefault("message", action)  # the original wording is not lost
            if not outcome and outcome_of(action) != "unknown":
                out["outcome"] = outcome_of(action)


# --- reading the columns of a file -------------------------------------------------------------------


@dataclass
class Table:
    format: str
    columns: list[str]
    values: dict[str, list[str]]  # filled values of the sampled rows
    rows: int


def _looks_tabular(path: Path, max_line: int) -> bool:
    good = bad = 0
    try:
        for _, record, _ in islice(read_records(path, "csv", max_line, mapped=True), 50):
            good, bad = good + (record is not None), bad + (record is None)
            if record is not None and len(record) < 2:
                return False
    except FileError:
        return False
    if not good and not bad:
        with path.open(encoding="utf-8-sig", errors="replace") as fh:
            return any(d in fh.readline(max_line) for d in ",;\t|")  # a header row and nothing else
    return good > 0 and good >= 4 * bad


def read_table(path: Path, requested: str, max_line: int) -> Table | None:
    """Column names and a sample of values. None for line-based logs, which have no columns to map."""
    validate_content(path)
    fmt = requested
    if fmt == "auto":
        try:
            fmt = detect_format(path)
        except FileError:
            if not _looks_tabular(path, max_line):
                raise
            fmt = "csv"
    if fmt in LINE_PARSERS:
        return None
    columns: dict[str, list[str]] = {}
    rows = 0
    reason = None
    for _, record, why in islice(read_records(path, fmt, max_line, mapped=True), SAMPLE_ROWS):
        if record is None:
            reason = reason or why
            continue
        rows += 1
        for name, value in record.items():
            filled = columns.setdefault(str(name), [])
            text = "" if value is None else str(value).strip()
            if text:
                filled.append(text)
    if not rows:
        raise FileError(f"No record could be read. First problem: {reason}." if reason
                        else "The file has column names but no records.")
    # Unnamed columns without a single value are leftovers of a spreadsheet.
    columns = {n: v for n, v in columns.items() if v or not re.fullmatch(r"Column \d+( \(\d+\))?", n)}
    if len(columns) > 200:
        raise FileError("The records have too many different columns.")
    if fmt != "json" and any(parse_ip(c) or _is_date(c) for c in columns):
        raise FileError("The first row looks like data. Add a row with column names and upload the file again.")
    return Table(fmt, list(columns), columns, rows)


def _is_date(text: str) -> bool:
    return not text.isdigit() and _valid("ts", text, None, datetime.now(UTC))


# --- suggestions -------------------------------------------------------------------------------------


def _by_name(column: str) -> tuple[float, str] | None:
    """Best field for a column name with a score. Above 2 the name is one the importer already knows."""
    if hit := _SQUASHED.get(re.sub(r"[\W_]+", "", fold(column))):
        return 3 - hit[1] / 100, hit[0]
    words = _words(column)
    if not words or any(p <= words for p in _OTHER):
        return None
    if words in _WHOLE:
        return 1.5, _WHOLE[words]
    scores: dict[str, float] = {}
    for field, phrases in _HINTS.items():
        found = [len(p) / len(words) for p in phrases if p <= words]
        if found:
            scores[field] = max(found)
    if not scores:
        return None
    best = max(scores.values())
    winners = [f for f, s in scores.items() if s == best]
    # Two equally good meanings are a question for the person, not a guess.
    return (best, winners[0]) if len(winners) == 1 and best >= 0.34 else None


def shares(table: Table, order: str | None) -> dict[str, dict[str, float]]:
    """For each column, the share of sampled values each typed field could read."""
    now = datetime.now(UTC)
    out = {}
    for column, values in table.values.items():
        per_column = _date_order(values) if order is None else order
        checks = {}
        for field in _TYPED:
            if values:
                checks[field] = round(sum(_valid(field, v, per_column, now) for v in values) / len(values), 3)
        out[column] = checks
    return out


def suggest(table: Table, saved: list[dict]) -> dict:
    """Proposes a field for each column. The person confirms or corrects every choice."""
    checks = shares(table, None)
    match = _find_saved(table, saved)
    chosen: dict[str, dict] = {}
    taken: set[str] = set()
    if match:
        for column, field in match["columns"].items():
            if column in table.values and field in ALIASES and field not in taken:
                chosen[column] = {"field": field, "source": "saved"}
                taken.add(field)
    if not match or match["signature"] != signature(table.columns):
        ranked = []
        for i, column in enumerate(table.columns):
            if column in chosen or _SECRET.search(fold(column)):
                continue
            hit = _by_name(column)
            if hit and hit[1] == "status_code" and checks[column].get("status_code", 1) < 0.5:
                # "Status" often holds words such as "failed" rather than web codes.
                hit = (hit[0], "outcome") if checks[column].get("outcome", 0) >= 0.5 else None
            if hit and hit[1] not in _TYPED and checks[column].get("src_ip") == 1:
                continue  # addresses are addresses, even in a column called "workstation"
            if hit and hit[1] == "event_id" and len(set(table.values[column])) < len(table.values[column]):
                continue  # repeated numbers would make separate events look like duplicates
            if hit and checks[column].get(hit[1], 1) >= 0.5:
                ranked.append((-hit[0], i, column, hit[1], "name" if hit[0] > 2 else "similar"))
        for _, _, column, field, source in sorted(ranked):
            if field not in taken:
                chosen[column] = {"field": field, "source": source}
                taken.add(field)
        for column in table.columns:
            if column in chosen or len(table.values[column]) < 3 or _SECRET.search(fold(column)) or any(
                    p <= _words(column) for p in _OTHER):
                continue
            for field in ("ts", "src_ip"):
                numbers = all(v.replace(".", "").isdigit() for v in table.values[column]) and field == "ts"
                if field not in taken and checks[column].get(field) == 1 and not numbers:
                    chosen[column] = {"field": field, "source": "values"}
                    taken.add(field)
                    break
    columns = []
    for name in table.columns:
        values = table.values[name]
        secret = bool(_SECRET.search(fold(name)))
        columns.append({
            "name": name, "sensitive": secret,
            "samples": [] if secret else [clean(redact(v), 60) or "" for v in dict.fromkeys(values[:50])][:3],
            "empty": not values, "checks": {f: s for f, s in checks[name].items() if s < 1},
            "date_order": _date_order(values),
            "date_only": bool(values) and checks[name].get("ts") == 1 and not any(
                ":" in _MIDNIGHT.sub("", v) or re.fullmatch(r"\d{10,}(\.\d+)?", v) for v in values),
            "time_only": bool(values) and all(map(_TIME.match, values)),
            "suggestion": chosen.get(name)})
    return {"structured": True, "format": table.format, "rows_sampled": table.rows, "columns": columns,
            "fields": fields(), "saved": bool(match), "date_order": match.get("date_order") if match else None,
            "time_column": match.get("time_column") if match else None}


# --- checking a choice -------------------------------------------------------------------------------


def check(table: Table | None, columns: dict[str, str | None], order: str | None = None,
          time_column: str | None = None) -> dict:
    """Validates a confirmed mapping against the file and returns what is stored with the import."""
    if table is None:
        raise MappingError("This log format has no columns to map.")
    labels = {f["name"]: f["label"] for f in fields()}
    if unknown := [c for c in columns if c not in table.values]:
        raise MappingError(f"The file has no column named “{unknown[0][:80]}”.")
    used: dict[str, str] = {}
    for column, field in columns.items():
        if not field:
            continue
        if field not in labels:
            raise MappingError(f"“{field[:40]}” is not a field of this application.")
        if field in used:
            raise MappingError(f"“{used[field]}” and “{column}” are both set to {labels[field]}. Choose one.")
        used[field] = column
    if missing := [labels[f] for f in REQUIRED if f not in used]:
        raise MappingError(f"Choose the column for: {', '.join(missing)}.")
    if not any(f in used for f in ANY_OF):
        raise MappingError(f"Choose at least one of: {', '.join(labels[f] for f in ANY_OF)}.")
    now = datetime.now(UTC)
    detected = _date_order(table.values[used["ts"]])
    order = detected if detected in ("day", "month") else (order or "day") if detected else None
    for field, what in (("ts", "dates"), ("src_ip", "IP addresses")):
        if field in used:
            values = table.values[used[field]]
            if (field == "ts" and not values) or (values and not any(_valid(field, v, order, now) for v in values)):
                raise MappingError(f"The values in “{used[field]}” are not {what} that can be read.")
    if time_column:
        if time_column in used.values():
            raise MappingError(f"“{time_column}” is already used for another field.")
        if not table.values.get(time_column) or not all(map(_TIME.match, table.values[time_column])):
            raise MappingError(f"“{time_column[:80]}” does not hold times such as 14:05.")
    return {"columns": {column: field for field, column in used.items()}, "date_order": order,
            "time_column": time_column or None}


# --- saved mappings ----------------------------------------------------------------------------------
# Kept in the organization's settings, so a company never sees the column names of another one.


def signature(columns: list[str]) -> str:
    return hashlib.sha256("\x1f".join(sorted(columns)).encode()).hexdigest()


def _find_saved(table: Table, saved: list[dict]) -> dict | None:
    own = signature(table.columns)
    if exact := next((s for s in saved if s.get("signature") == own), None):
        return exact
    # The same export with columns added or removed: every mapped column must still be there.
    usable = [s for s in saved if len(s.get("columns", {})) >= 2 and all(
        c in table.values for c in [*s["columns"], *filter(None, [s.get("time_column")])])]
    return max(usable, key=lambda s: len(s["columns"]), default=None)


def remember(saved: list[dict], table: Table, mapping: dict) -> list[dict]:
    own = signature(table.columns)
    entry = {"signature": own, **mapping, "updated_at": datetime.now(UTC).isoformat()}
    return [entry, *(s for s in saved if s.get("signature") != own)][:MAX_SAVED]
