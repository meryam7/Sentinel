from datetime import UTC, datetime, timedelta

import numpy as np
import pytest

from app.detection.engine import COLUMNS, to_frame
from app.detection.rules import RULE_TYPES, episodes, validate_params

T0 = datetime(2026, 11, 2, 9, tzinfo=UTC)


def frame(events: list[dict]):
    rows = [tuple({"id": i, "category": "authentication", "action": "login", "outcome": "failure",
                   "src_ip": "192.0.2.1", "username": "bob"} .get(c) if c not in e else e[c] for c in COLUMNS)
            for i, e in enumerate(sorted(events, key=lambda e: e["ts"]))]
    return to_frame(rows)


def run(rule: str, events: list[dict], severity="medium", **params):
    return RULE_TYPES[rule].detect(frame(events), validate_params(rule, params), severity)


def at(**kw):
    return T0 + timedelta(**kw)


def test_episodes_merge_and_separate():
    times = np.array([0, 1, 2, 3, 100, 101, 102], dtype="datetime64[s]").astype("datetime64[ns]")
    assert episodes(times, 3, timedelta(seconds=10)) == [(0, 3, 4), (4, 6, 3)]
    assert episodes(times, 5, timedelta(seconds=10)) == []


def test_failed_logins_threshold_is_exact():
    events = [{"ts": at(seconds=i)} for i in range(5)]
    assert run("failed_logins", events[:4]) == []
    [hit] = run("failed_logins", events)
    assert (hit.entity, hit.event_count, hit.severity) == ("192.0.2.1", 5, "medium")
    assert run("failed_logins", [{"ts": at(minutes=5 * i)} for i in range(5)]) == []


def test_success_after_failures_raises_severity():
    events = [{"ts": at(seconds=i)} for i in range(5)] + [{"ts": at(seconds=20), "outcome": "success"}]
    [hit] = run("failed_logins", events)
    assert hit.severity == "high" and hit.evidence["followed_by_success"]


def test_grouping_by_account_catches_distributed_attempts():
    events = [{"ts": at(seconds=i), "src_ip": f"192.0.2.{i}"} for i in range(6)]
    assert run("failed_logins", events) == []
    assert run("failed_logins", events, group_by="username")[0].entity == "bob"


def test_sessions_are_not_login_attempts():
    events = [{"ts": at(seconds=i), "action": "session_closed", "outcome": "success"} for i in range(50)]
    assert run("auth_frequency", events) == []
    assert run("auth_frequency", [e | {"action": "login"} for e in events])[0].event_count == 50


def test_account_spread():
    events = [{"ts": at(seconds=i), "username": f"u{i}"} for i in range(8)]
    assert run("account_spread", events, "high")[0].evidence["distinct_accounts"] == 8
    assert run("account_spread", [e | {"username": "same"} for e in events]) == []


def test_suspicious_access():
    web = {"category": "web", "action": "http_request", "username": None}
    probes = [web | {"ts": at(seconds=i), "path": "/.env", "status_code": 404} for i in range(10)]
    [hit] = run("suspicious_access", probes)
    assert hit.severity == "medium" and hit.evidence["sensitive_paths"] == 10
    [hit] = run("suspicious_access", probes[:9] + [probes[9] | {"status_code": 200}])
    assert hit.severity == "high" and hit.evidence["answered_probes"] == 1
    assert run("suspicious_access", [p | {"path": "/missing"} for p in probes]) == []


def test_geo_change_needs_country_and_time():
    def login(hours, country):
        return {"ts": at(hours=hours), "outcome": "success", "country": country}

    [hit] = run("geo_change", [login(0, "TN"), login(1, "BR")], "low")
    assert hit.evidence["countries"] == ["TN", "BR"] and "VPN" in hit.description
    assert run("geo_change", [login(0, "TN"), login(9, "BR")]) == []
    assert run("geo_change", [login(0, None), login(1, "BR")]) == []


def test_request_rate():
    events = [{"ts": at(milliseconds=400 * i), "category": "web", "action": "http_request", "status_code": 200}
              for i in range(130)]
    assert run("request_rate", events)[0].event_count == 130
    assert run("request_rate", events, threshold=200) == []


def test_baseline_deviation():
    steady = [{"ts": at(hours=h, minutes=m), "category": "web"} for h in range(48) for m in range(0, 60, 6)]
    assert run("baseline_deviation", steady) == []
    spike = steady + [{"ts": at(hours=48, seconds=s), "category": "web"} for s in range(200)]
    [hit] = run("baseline_deviation", spike)
    assert hit.event_count == 200 and hit.evidence["baseline_median"] == 10
    early = [{"ts": at(seconds=s), "category": "web"} for s in range(200)]
    assert run("baseline_deviation", early) == [], "no baseline yet"


@pytest.mark.parametrize("rule", RULE_TYPES)
def test_every_rule_accepts_empty_input(rule):
    assert run(rule, []) == []


@pytest.mark.parametrize(("rule", "params"), [
    ("failed_logins", {"threshold": 1}), ("failed_logins", {"threshold": "5"}), ("failed_logins", {"threshold": 5.5}),
    ("failed_logins", {"threshold": True}), ("failed_logins", {"nope": 1}), ("failed_logins", {"group_by": "path"}),
    ("baseline_deviation", {"deviation": float("nan")}),
    ("baseline_deviation", {"baseline_days": 1, "min_history_hours": 48}),
])
def test_invalid_parameters(rule, params):
    with pytest.raises(ValueError):
        validate_params(rule, params)
