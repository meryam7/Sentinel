"""Rule types: parameter definitions and pure detector functions.

A detector takes a time-ordered DataFrame of events and returns candidates. It performs no I/O, so each
one can be tested in isolation. A candidate describes activity worth reviewing; it is not a verdict.
"""
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import datetime, timedelta

import numpy as np
import pandas as pd

SEVERITY_ORDER = ["info", "low", "medium", "high", "critical"]
MAX_EVIDENCE_IDS = 100


@dataclass(slots=True)
class Candidate:
    entity_type: str
    entity: str
    window_start: datetime
    window_end: datetime
    event_count: int
    title: str
    description: str
    severity: str
    score: float | None = None
    evidence: dict = field(default_factory=dict)


@dataclass(frozen=True)
class Param:
    label: str
    default: int | float | str
    min: float | None = None
    max: float | None = None
    options: tuple[str, ...] = ()
    help: str = ""

    def validate(self, name: str, value):
        if self.options:
            if value not in self.options:
                raise ValueError(f"{name} must be one of: {', '.join(self.options)}")
            return value
        if isinstance(value, bool) or not isinstance(value, int | float) or not np.isfinite(value):
            raise ValueError(f"{name} must be a number")
        if isinstance(self.default, int):
            if value != int(value):
                raise ValueError(f"{name} must be a whole number")
            value = int(value)
        if not self.min <= value <= self.max:
            raise ValueError(f"{name} must be between {self.min:g} and {self.max:g}")
        return value

    def spec(self) -> dict:
        return {"label": self.label, "default": self.default, "min": self.min, "max": self.max,
                "options": list(self.options), "help": self.help}


@dataclass(frozen=True)
class RuleType:
    key: str
    name: str
    description: str
    severity: str
    params: dict[str, Param]
    detect: Callable[[pd.DataFrame, dict, str], list[Candidate]]
    lookback: Callable[[dict], timedelta]


def raise_severity(severity: str, steps: int = 1) -> str:
    return SEVERITY_ORDER[min(SEVERITY_ORDER.index(severity) + steps, len(SEVERITY_ORDER) - 1)]


def _count(n: int, noun: str) -> str:
    return f"{n:,} {noun}{'' if n == 1 else 's'}"


def episodes(times: np.ndarray, threshold: int, window: timedelta) -> list[tuple[int, int, int]]:
    """Runs where at least `threshold` events fall in a sliding window.

    Overlapping qualifying windows merge into one episode, so a long burst gives one finding rather than
    hundreds. Returns (first index, last index, peak count in a window), indices inclusive.
    """
    width = np.timedelta64(int(window.total_seconds() * 1e9), "ns")
    ends = np.arange(len(times))
    starts = np.searchsorted(times, times - width, side="right")
    counts = ends - starts + 1
    out: list[tuple[int, int, int]] = []
    for end in np.flatnonzero(counts >= threshold):
        start, peak = int(starts[end]), int(counts[end])
        if out and start <= out[-1][1]:
            first, _, best = out[-1]
            out[-1] = (first, int(end), max(best, peak))
        else:
            out.append((start, int(end), peak))
    return out


def _times(df: pd.DataFrame) -> np.ndarray:
    return df["ts"].dt.tz_convert("UTC").dt.tz_localize(None).to_numpy(dtype="datetime64[ns]")


def _logins(df: pd.DataFrame) -> pd.DataFrame:
    """Login attempts. Session open/close and duplicate sshd messages are not attempts."""
    auth = df[(df["category"] == "authentication") & df["outcome"].isin(["success", "failure"])]
    return auth[~auth["action"].str.contains("session|logout|log_out|logoff", regex=True, na=False)]


def _ids(part: pd.DataFrame) -> list[int]:
    return [int(i) for i in part["id"].head(MAX_EVIDENCE_IDS)]


def _top(series: pd.Series, n: int = 5) -> list[dict]:
    return [{"value": str(k), "count": int(v)} for k, v in series.dropna().value_counts().head(n).items()]


def _bounds(part: pd.DataFrame) -> tuple[datetime, datetime]:
    return part["ts"].iloc[0].to_pydatetime(), part["ts"].iloc[-1].to_pydatetime()


def failed_logins(df: pd.DataFrame, p: dict, severity: str) -> list[Candidate]:
    entity, window = p["group_by"], timedelta(minutes=p["window_minutes"])
    logins = _logins(df).dropna(subset=[entity])
    out = []
    for value, group in logins[logins["outcome"] == "failure"].groupby(entity, sort=False):
        for first, last, peak in episodes(_times(group), p["threshold"], window):
            part = group.iloc[first : last + 1]
            start, end = _bounds(part)
            after = logins[(logins[entity] == value) & (logins["outcome"] == "success")
                           & (logins["ts"] >= start) & (logins["ts"] <= end + window)]
            succeeded = len(after) > 0
            text = f"{_count(len(part), 'failed login')} with up to {peak:,} in {p['window_minutes']} minutes."
            if succeeded:
                text += " A successful login followed, so check whether that session was expected."
            out.append(Candidate(
                entity, str(value), start, end, len(part),
                f"Repeated failed logins {'from' if entity == 'src_ip' else 'for'} {value}", text,
                raise_severity(severity) if succeeded else severity, float(peak),
                {"event_ids": _ids(pd.concat([after.head(5), part])), "peak_in_window": peak,
                 "threshold": p["threshold"], "followed_by_success": succeeded,
                 "usernames": _top(part["username"]), "source_addresses": _top(part["src_ip"])},
            ))
    return out


def auth_frequency(df: pd.DataFrame, p: dict, severity: str) -> list[Candidate]:
    entity, window = p["group_by"], timedelta(minutes=p["window_minutes"])
    out = []
    for value, group in _logins(df).dropna(subset=[entity]).groupby(entity, sort=False):
        for first, last, peak in episodes(_times(group), p["threshold"], window):
            part = group.iloc[first : last + 1]
            failures = int((part["outcome"] == "failure").sum())
            out.append(Candidate(
                entity, str(value), *_bounds(part), len(part),
                f"High authentication frequency for {value}",
                f"{_count(len(part), 'login attempt')} ({failures:,} failed) with up to {peak:,} in "
                f"{p['window_minutes']} minutes. Automation and shared accounts can also cause this.",
                severity, float(peak),
                {"event_ids": _ids(part), "peak_in_window": peak, "threshold": p["threshold"],
                 "failed": failures, "source_addresses": _top(part["src_ip"]), "usernames": _top(part["username"])},
            ))
    return out


def account_spread(df: pd.DataFrame, p: dict, severity: str) -> list[Candidate]:
    window = pd.Timedelta(minutes=p["window_minutes"])
    logins = _logins(df)
    failures = logins[logins["outcome"] == "failure"].dropna(subset=["src_ip", "username"])
    out = []
    for ip, group in failures.groupby("src_ip", sort=False):
        if group["username"].nunique() < p["distinct_accounts"]:
            continue
        # Fixed windows aligned to the epoch keep repeated runs stable.
        for _, part in group.groupby(group["ts"].dt.floor(window)):
            accounts = part["username"].nunique()
            if accounts >= p["distinct_accounts"]:
                out.append(Candidate(
                    "src_ip", str(ip), *_bounds(part), len(part),
                    f"Failed logins across {accounts} accounts from {ip}",
                    f"{_count(len(part), 'failed login')} for {accounts} different accounts within "
                    f"{p['window_minutes']} minutes. A shared gateway can look similar.",
                    severity, float(accounts),
                    {"event_ids": _ids(part), "distinct_accounts": accounts,
                     "threshold": p["distinct_accounts"], "usernames": _top(part["username"], 10)},
                ))
    return out


SENSITIVE_PATHS = (
    r"(?i)(?:\.\./|%2e%2e|/\.env|/\.git|/\.aws|/wp-(?:admin|login)|/phpmyadmin|/etc/passwd|/server-status"
    r"|/actuator|/cgi-bin|/xmlrpc\.php|union(?:\s|\+|%20)+select|<script|%3cscript|/\.ssh)"
)


def suspicious_access(df: pd.DataFrame, p: dict, severity: str) -> list[Candidate]:
    window = timedelta(minutes=p["window_minutes"])
    web = df["category"] == "web"
    sensitive = web & df["path"].str.contains(SENSITIVE_PATHS, regex=True, na=False)
    denied = web & df["status_code"].isin([401, 403])
    blocked = (df["category"] == "firewall") & (df["outcome"] == "failure")
    hits = df[sensitive | denied | blocked].dropna(subset=["src_ip"])
    out = []
    for ip, group in hits.groupby("src_ip", sort=False):
        for first, last, peak in episodes(_times(group), p["threshold"], window):
            part = group.iloc[first : last + 1]
            probes = part[sensitive.loc[part.index]]
            answered = int(((probes["status_code"] >= 200) & (probes["status_code"] < 300)).sum())
            counts = {"sensitive_paths": len(probes), "denied_requests": int(denied.loc[part.index].sum()),
                      "blocked_connections": int(blocked.loc[part.index].sum())}
            text = ", ".join(f"{v:,} {k.replace('_', ' ')}" for k, v in counts.items() if v) + "."
            if answered:
                text += f" {_count(answered, 'sensitive path request')} returned a success status; check the response."
            out.append(Candidate(
                "src_ip", str(ip), *_bounds(part), len(part), f"Multiple suspicious access events from {ip}",
                text[0].upper() + text[1:], raise_severity(severity) if answered else severity, float(peak),
                {"event_ids": _ids(pd.concat([probes, part]).drop_duplicates("id")), "peak_in_window": peak,
                 "threshold": p["threshold"], **counts, "answered_probes": answered, "paths": _top(part["path"]),
                 "ports": _top(part["dst_port"].dropna().astype(int))},
            ))
    return out


def geo_change(df: pd.DataFrame, p: dict, severity: str) -> list[Candidate]:
    logins = _logins(df)
    logins = logins[logins["outcome"] == "success"].dropna(subset=["username", "country"])
    window = pd.Timedelta(hours=p["window_hours"])
    out = []
    for user, group in logins.groupby("username", sort=False):
        previous = group.shift(1)
        changed = (group["country"] != previous["country"]) & (group["ts"] - previous["ts"] <= window)
        for i in np.flatnonzero(changed.to_numpy(dtype=bool, na_value=False)):
            part = group.iloc[i - 1 : i + 1]
            before, after = part["country"]
            hours = (part["ts"].iloc[1] - part["ts"].iloc[0]).total_seconds() / 3600
            out.append(Candidate(
                "username", str(user), *_bounds(part), 2, f"Location change for {user}: {before} to {after}",
                f"Successful logins recorded in {before} and {after} {hours:.1f} hours apart. Location comes from "
                "the log source and may be wrong; VPNs, proxies and mobile networks commonly cause this.",
                severity, None,
                {"event_ids": _ids(part), "countries": [before, after], "hours_between": round(hours, 2),
                 "source_addresses": _top(part["src_ip"])},
            ))
    return out


def request_rate(df: pd.DataFrame, p: dict, severity: str) -> list[Candidate]:
    window = timedelta(seconds=p["window_seconds"])
    out = []
    for ip, group in df[df["category"] == "web"].dropna(subset=["src_ip"]).groupby("src_ip", sort=False):
        for first, last, peak in episodes(_times(group), p["threshold"], window):
            part = group.iloc[first : last + 1]
            errors = float((part["status_code"] >= 400).mean())
            out.append(Candidate(
                "src_ip", str(ip), *_bounds(part), len(part), f"High request rate from {ip}",
                f"{_count(len(part), 'request')} with up to {peak:,} in {p['window_seconds']} seconds; "
                f"{errors:.0%} returned an error. Crawlers, monitoring and shared proxies can also cause this.",
                severity, float(peak),
                {"event_ids": _ids(part), "peak_in_window": peak, "threshold": p["threshold"],
                 "error_ratio": round(errors, 3), "paths": _top(part["path"]), "user_agents": _top(part["user_agent"])},
            ))
    return out


def baseline_deviation(df: pd.DataFrame, p: dict, severity: str) -> list[Candidate]:
    """Compares each hour with the same category's preceding hours using the median and MAD.

    Both are robust: earlier spikes barely move them, unlike a mean and standard deviation.
    """
    if df.empty:
        return []
    history = p["baseline_days"] * 24
    first, last = df["ts"].iloc[0].floor("h"), df["ts"].iloc[-1].floor("h")
    index = pd.date_range(first, last, freq="h")
    out = []
    for category, group in df.groupby("category", sort=False):
        hourly = group.groupby(group["ts"].dt.floor("h")).size().reindex(index, fill_value=0)
        prior = hourly.shift(1).rolling(history, min_periods=p["min_history_hours"])
        median = prior.median()
        mad = prior.apply(lambda w: np.nanmedian(np.abs(w - np.nanmedian(w))), raw=True)
        # A floor based on Poisson noise stops a perfectly quiet history from making every change extreme.
        spread = np.maximum(1.4826 * mad, np.sqrt(np.maximum(median, 1.0)))
        z = (hourly - median) / spread
        flagged = z[(z >= p["deviation"]) & (hourly >= p["min_events"])]
        for hour, value in flagged.items():
            part = group[group["ts"].dt.floor("h") == hour]
            usual = float(median[hour])
            out.append(Candidate(
                "category", str(category), hour.to_pydatetime(), (hour + pd.Timedelta(hours=1)).to_pydatetime(),
                len(part), f"Unusual volume of {category} events",
                f"{_count(len(part), 'event')} in one hour against a usual {usual:,.0f} over the preceding "
                f"{p['baseline_days']} days. Releases, batch jobs and seasonal traffic can also cause this.",
                severity, round(float(value), 2),
                {"event_ids": _ids(part), "baseline_median": usual, "deviation": round(float(value), 2),
                 "threshold": p["deviation"], "source_addresses": _top(part["src_ip"])},
            ))
    return out


def _minutes(p: dict) -> timedelta:
    return timedelta(minutes=2 * p["window_minutes"])


GROUP_BY = Param("Group by", "src_ip", options=("src_ip", "username"))

RULE_TYPES: dict[str, RuleType] = {r.key: r for r in (
    RuleType("failed_logins", "Repeated failed logins",
             "Several failed logins for the same address or account in a short period. Severity rises one level "
             "when a successful login follows.", "medium",
             {"threshold": Param("Failed logins", 5, 2, 10_000),
              "window_minutes": Param("Window (minutes)", 10, 1, 1440), "group_by": GROUP_BY},
             failed_logins, _minutes),
    RuleType("auth_frequency", "Unusual authentication frequency",
             "More login attempts than expected for one account or address, whether or not they succeed.", "low",
             {"threshold": Param("Login attempts", 30, 2, 100_000),
              "window_minutes": Param("Window (minutes)", 10, 1, 1440),
              "group_by": Param("Group by", "username", options=("username", "src_ip"))},
             auth_frequency, _minutes),
    RuleType("account_spread", "Failed logins across many accounts",
             "One address fails to log in to many different accounts.", "high",
             {"distinct_accounts": Param("Different accounts", 8, 2, 10_000),
              "window_minutes": Param("Window (minutes)", 30, 1, 1440)},
             account_spread, _minutes),
    RuleType("suspicious_access", "Multiple suspicious access events",
             "Requests for sensitive paths, refused requests (401, 403) and blocked connections from one address.",
             "medium",
             {"threshold": Param("Suspicious events", 10, 2, 100_000),
              "window_minutes": Param("Window (minutes)", 10, 1, 1440)},
             suspicious_access, _minutes),
    RuleType("geo_change", "Unexpected location change",
             "Successful logins by one account from two countries in a short period. Runs only on events whose "
             "log source supplied a country; Sentinel never looks locations up.", "low",
             {"window_hours": Param("Window (hours)", 4, 1, 168)},
             geo_change, lambda p: timedelta(hours=p["window_hours"])),
    RuleType("request_rate", "Abnormal request rate",
             "One address sends more web requests than the threshold allows.", "medium",
             {"threshold": Param("Requests", 120, 5, 1_000_000),
              "window_seconds": Param("Window (seconds)", 60, 1, 3600)},
             request_rate, lambda p: timedelta(seconds=2 * p["window_seconds"])),
    RuleType("baseline_deviation", "Activity outside the baseline",
             "Hourly event volume far above the recent median for the same category.", "low",
             {"deviation": Param("Deviation (robust z-score)", 6.0, 2, 100),
              "baseline_days": Param("Baseline (days)", 7, 1, 30),
              "min_history_hours": Param("Minimum history (hours)", 24, 6, 720),
              "min_events": Param("Minimum events in the hour", 50, 1, 1_000_000)},
             baseline_deviation, lambda p: timedelta(days=p["baseline_days"])),
)}


def validate_params(rule_type: str, params: dict) -> dict:
    spec = RULE_TYPES[rule_type].params
    if unknown := set(params) - set(spec):
        raise ValueError(f"unknown parameter: {', '.join(sorted(unknown))}")
    merged = {name: item.validate(name, params.get(name, item.default)) for name, item in spec.items()}
    if rule_type == "baseline_deviation" and merged["min_history_hours"] > merged["baseline_days"] * 24:
        raise ValueError("min_history_hours cannot exceed the baseline length")
    return merged
