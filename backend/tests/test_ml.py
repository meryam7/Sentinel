from datetime import UTC, datetime, timedelta

import numpy as np
import pandas as pd
import pytest

from app.ml import pipeline
from app.ml.features import FEATURE_NAMES, build_features
from tests.test_rules import at, frame


def test_features():
    web = {"category": "web", "action": "http_request", "username": None, "outcome": "success"}
    x = build_features(frame([
        {"ts": at(minutes=1)}, {"ts": at(minutes=1)}, {"ts": at(minutes=2), "outcome": "success"},
        {"ts": at(minutes=5), "src_ip": "192.0.2.2"},
        web | {"ts": at(minutes=3), "path": "/a", "status_code": 200, "bytes": 2_000_000},
        web | {"ts": at(minutes=3), "path": "/b", "status_code": 500, "outcome": "failure"},
        web | {"ts": at(minutes=70), "path": "/a", "status_code": 200},
        {"ts": at(minutes=4), "src_ip": None},
    ]), 60)
    assert len(x) == 3
    row = x.loc[("192.0.2.1", pd.Timestamp(at()))]
    assert row["event_count"] == 5 and row["failed_logins"] == 2 and row["auth_attempts"] == 3
    assert row["auth_failure_ratio"] == pytest.approx(2 / 3) and row["error_ratio"] == 0.5
    assert row["peak_per_minute"] == 2 and row["megabytes"] == 2 and row["distinct_paths"] == 2
    assert row["addresses_per_user"] == 2


def test_no_features_without_events():
    assert build_features(frame([]), 60).empty


def synthetic(n=400, seed=0) -> pd.DataFrame:
    rng = np.random.default_rng(seed)
    start = datetime(2026, 11, 1, tzinfo=UTC)
    index = pd.MultiIndex.from_arrays(
        [[f"10.0.0.{i % 20}" for i in range(n)], pd.to_datetime([start + timedelta(hours=i // 20) for i in range(n)])],
        names=["src_ip", "window_start"])
    x = pd.DataFrame(0.0, index=index, columns=FEATURE_NAMES)
    x["event_count"] = rng.poisson(20, n)
    x["peak_per_minute"] = rng.poisson(3, n)
    x["distinct_paths"] = rng.poisson(6, n)
    return x


def test_training_is_reproducible_and_flags_outliers():
    x = synthetic()
    bundle, threshold, metrics = pipeline.train(x, window_minutes=60, n_estimators=50)
    _, again, _ = pipeline.train(x, window_minutes=60, n_estimators=50)
    assert threshold == again
    assert metrics["train_windows"] == 320 and metrics["holdout_windows"] == 80
    assert metrics["train_flagged_ratio"] == pytest.approx(0.02, abs=0.01)
    odd = x.iloc[[0]].copy()
    odd[["event_count", "failed_logins", "auth_attempts", "auth_failure_ratio"]] = [500, 400, 400, 1]
    result = pipeline.score(bundle, odd, threshold)
    assert bool(result["is_anomaly"].iloc[0]) and bool(result["lof_agrees"].iloc[0])
    reasons = {r["feature"] for r in pipeline.explain(bundle, odd.iloc[0])}
    assert reasons & {"failed_logins", "auth_attempts", "auth_failure_ratio"}


def test_too_little_data():
    with pytest.raises(pipeline.NotEnoughData):
        pipeline.train(synthetic(40), window_minutes=60)


def test_artifact_signature():
    bundle, threshold, _ = pipeline.train(synthetic(100), window_minutes=60, n_estimators=50)
    data, signature = pipeline.dump(bundle, b"key")
    assert pipeline.load(data, signature, b"key").window_minutes == 60
    for args in ((data + b"x", signature, b"key"), (data, signature, b"other"), (data, None, b"key")):
        with pytest.raises(ValueError, match="signature"):
            pipeline.load(*args)
