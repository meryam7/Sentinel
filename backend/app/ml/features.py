"""Behavioural features: one row per source address per time window."""
import numpy as np
import pandas as pd

FEATURES: dict[str, str] = {
    "event_count": "Events in the window",
    "peak_per_minute": "Busiest minute (events)",
    "auth_attempts": "Login attempts",
    "failed_logins": "Failed logins",
    "auth_failure_ratio": "Share of logins that failed",
    "distinct_usernames": "Different accounts",
    "addresses_per_user": "Most addresses used by one of its accounts",
    "distinct_paths": "Different paths requested",
    "error_ratio": "Share of web requests with an error",
    "blocked_connections": "Blocked connections",
    "distinct_ports": "Different destination ports",
    "megabytes": "Data transferred (MB)",
    "mean_session_minutes": "Mean session length (minutes)",
}
FEATURE_NAMES = list(FEATURES)
RATIOS = ("auth_failure_ratio", "error_ratio")
INDEX = ["src_ip", "window_start"]


def build_features(events: pd.DataFrame, window_minutes: int) -> pd.DataFrame:
    """Indexed by (src_ip, window_start). Events without a source address cannot be attributed and are skipped."""
    df = events.dropna(subset=["src_ip"])
    if df.empty:
        return pd.DataFrame(columns=FEATURE_NAMES, index=pd.MultiIndex.from_arrays([[], []], names=INDEX), dtype=float)
    df = df.assign(window_start=df["ts"].dt.floor(f"{window_minutes}min"))
    login = (df["category"] == "authentication") & df["outcome"].isin(["success", "failure"]) & ~df[
        "action"].str.contains("session|logout", regex=True, na=False)
    failed = login & (df["outcome"] == "failure")
    web = df["category"] == "web"
    flags = df.assign(
        auth_attempts=login, failed_logins=failed, web=web,
        web_errors=web & (df["status_code"] >= 400),
        blocked_connections=(df["category"] == "firewall") & (df["outcome"] == "failure"),
        web_path=df["path"].where(web),
        fw_port=df["dst_port"].where(df["category"] == "firewall"),
    )
    grouped = flags.groupby(INDEX)
    out = grouped.agg(
        event_count=("ts", "size"),
        auth_attempts=("auth_attempts", "sum"),
        failed_logins=("failed_logins", "sum"),
        distinct_usernames=("username", "nunique"),
        distinct_paths=("web_path", "nunique"),
        blocked_connections=("blocked_connections", "sum"),
        distinct_ports=("fw_port", "nunique"),
        megabytes=("bytes", "sum"),
        mean_session_minutes=("session_seconds", "mean"),
        web=("web", "sum"),
        web_errors=("web_errors", "sum"),
    ).astype(float)
    out["megabytes"] /= 1e6
    out["mean_session_minutes"] = out["mean_session_minutes"].fillna(0) / 60
    # Ratios are 0 when the denominator is 0: no logins is not evidence of failing logins.
    out["auth_failure_ratio"] = out["failed_logins"] / out["auth_attempts"].clip(lower=1)
    out["error_ratio"] = out["web_errors"] / out["web"].clip(lower=1)
    per_minute = flags.groupby([*INDEX, flags["ts"].dt.floor("min")]).size()
    out["peak_per_minute"] = per_minute.groupby(level=INDEX).max()

    named = df.dropna(subset=["username"])
    spread = named.groupby(["window_start", "username"])["src_ip"].nunique().rename("n").reset_index()
    pairs = named[[*INDEX, "username"]].drop_duplicates().merge(spread, on=["window_start", "username"])
    out["addresses_per_user"] = pairs.groupby(INDEX)["n"].max().reindex(out.index)
    return out[FEATURE_NAMES].fillna(0.0).astype(np.float64).sort_index(level="window_start", kind="stable")
