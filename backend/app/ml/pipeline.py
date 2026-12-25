"""Training and scoring of the unsupervised detector. No database access."""
import hashlib
import hmac
import io
import warnings
from dataclasses import dataclass

import joblib
import numpy as np
import pandas as pd
import sklearn
from sklearn.cluster import DBSCAN
from sklearn.ensemble import IsolationForest
from sklearn.neighbors import LocalOutlierFactor, NearestNeighbors
from sklearn.preprocessing import StandardScaler

from app.ml.features import FEATURE_NAMES, FEATURES, RATIOS

MIN_WINDOWS = 60
SAMPLE_CAP = 5000  # LOF and DBSCAN compare neighbours, so they run on a bounded sample
_LOG = np.array([name not in RATIOS for name in FEATURE_NAMES])


class NotEnoughData(ValueError):
    pass


@dataclass
class Bundle:
    scaler: StandardScaler
    forest: IsolationForest
    lof: LocalOutlierFactor
    lof_threshold: float
    median: np.ndarray
    window_minutes: int

    def transform(self, x: pd.DataFrame) -> np.ndarray:
        return self.scaler.transform(_log(x))


def _log(x: pd.DataFrame) -> np.ndarray:
    """Counts are heavily skewed; ratios already lie between 0 and 1."""
    values = x[FEATURE_NAMES].to_numpy(dtype=float).copy()
    values[:, _LOG] = np.log1p(values[:, _LOG])
    return values


def train(x: pd.DataFrame, *, window_minutes: int, contamination: float = 0.02, n_estimators: int = 200,
          seed: int = 42) -> tuple[Bundle, float, dict]:
    """Fits on the oldest 80 % of windows and reports on the newest 20 %, as in real use."""
    if len(x) < MIN_WINDOWS:
        raise NotEnoughData(f"Training needs at least {MIN_WINDOWS} activity windows; this range has {len(x)}.")
    x = x.sort_index(level="window_start", kind="stable")
    cut = int(len(x) * 0.8)
    fit, holdout = x.iloc[:cut], x.iloc[cut:]
    scaler = StandardScaler().fit(_log(fit))
    z_fit = scaler.transform(_log(fit))
    forest = IsolationForest(n_estimators=n_estimators, random_state=seed, n_jobs=1).fit(z_fit)

    rng = np.random.default_rng(seed)
    sample = z_fit if len(z_fit) <= SAMPLE_CAP else z_fit[rng.choice(len(z_fit), SAMPLE_CAP, replace=False)]
    with warnings.catch_warnings():
        # Many windows are identical (one request, no errors); LOF warns about that.
        warnings.simplefilter("ignore")
        lof = LocalOutlierFactor(n_neighbors=min(35, len(sample) - 1), novelty=True).fit(sample)
        lof_sample = -lof.score_samples(sample)
    lof_threshold = float(np.quantile(lof_sample, 1 - contamination))
    bundle = Bundle(scaler, forest, lof, lof_threshold, np.median(z_fit, axis=0), window_minutes)

    train_scores = -forest.score_samples(z_fit)
    threshold = float(np.quantile(train_scores, 1 - contamination))
    z_hold = scaler.transform(_log(holdout))
    hold_scores = -forest.score_samples(z_hold)

    noise, clusters, eps = _dbscan(sample)
    forest_flags = -forest.score_samples(sample) >= threshold
    metrics = {
        "windows": len(x), "train_windows": len(fit), "holdout_windows": len(holdout),
        "train_flagged_ratio": _ratio(train_scores >= threshold),
        "holdout_flagged_ratio": _ratio(hold_scores >= threshold),
        "score_quantiles": {
            name: {f"p{q}": round(float(np.quantile(s, q / 100)), 4) for q in (5, 25, 50, 75, 95, 99)}
            for name, s in (("train", train_scores), ("holdout", hold_scores))
        },
        "histogram": _histogram(train_scores, hold_scores),
        "lof": {"threshold": round(lof_threshold, 4),
                "agreement": _jaccard(forest_flags, lof_sample >= lof_threshold)},
        "dbscan": {"eps": round(eps, 4), "clusters": clusters, "noise_ratio": _ratio(noise),
                   "agreement": _jaccard(forest_flags, noise)},
        "train_range": _range(fit), "holdout_range": _range(holdout),
        "library": f"scikit-learn {sklearn.__version__}",
    }
    return bundle, threshold, metrics


def _dbscan(sample: np.ndarray) -> tuple[np.ndarray, int, float]:
    """DBSCAN has no predict step, so it serves as a training-time comparison only."""
    k = min(2 * sample.shape[1], len(sample) - 1)
    distances = NearestNeighbors(n_neighbors=k).fit(sample).kneighbors(sample)[0][:, -1]
    eps = max(float(np.quantile(distances, 0.95)), 1e-3)
    labels = DBSCAN(eps=eps, min_samples=k).fit_predict(sample)
    return labels == -1, len(set(labels) - {-1}), eps


def _ratio(mask: np.ndarray) -> float:
    return round(float(np.mean(mask)), 4) if len(mask) else 0.0


def _jaccard(a: np.ndarray, b: np.ndarray) -> float | None:
    union = np.sum(a | b)
    return round(float(np.sum(a & b) / union), 3) if union else None


def _histogram(train_scores: np.ndarray, hold_scores: np.ndarray) -> list[dict]:
    both = np.concatenate([train_scores, hold_scores])
    edges = np.linspace(both.min(), both.max() + 1e-9, 25)
    a, b = np.histogram(train_scores, edges)[0], np.histogram(hold_scores, edges)[0]
    return [{"from": round(float(edges[i]), 4), "to": round(float(edges[i + 1]), 4),
             "train": int(a[i]), "holdout": int(b[i])} for i in range(len(a))]


def _range(x: pd.DataFrame) -> list[str]:
    windows = x.index.get_level_values("window_start")
    return [windows.min().isoformat(), windows.max().isoformat()]


def score(bundle: Bundle, x: pd.DataFrame, threshold: float) -> pd.DataFrame:
    """Scores run from 0 to 1, higher is more unusual. They are not probabilities of an attack."""
    if x.empty:
        return pd.DataFrame(columns=["score", "is_anomaly", "lof_agrees"], index=x.index)
    z = bundle.transform(x)
    scores = -bundle.forest.score_samples(z)
    lof = -bundle.lof.score_samples(z) >= bundle.lof_threshold
    return pd.DataFrame({"score": scores, "is_anomaly": scores >= threshold, "lof_agrees": lof}, index=x.index)


def explain(bundle: Bundle, row: pd.Series, top: int = 4) -> list[dict]:
    """Features furthest from the training median, in standard deviations. Descriptive, not causal."""
    frame = row[FEATURE_NAMES].to_frame().T
    gap = bundle.transform(frame)[0] - bundle.median
    order = np.argsort(-np.abs(gap))[:top]
    typical = bundle.scaler.inverse_transform(bundle.median.reshape(1, -1))[0]
    typical = np.where(_LOG, np.expm1(typical), typical)
    return [{"feature": FEATURE_NAMES[i], "label": FEATURES[FEATURE_NAMES[i]],
             "value": round(float(row[FEATURE_NAMES[i]]), 3), "typical": round(float(typical[i]), 3),
             "deviation": round(float(gap[i]), 2)} for i in order if abs(gap[i]) >= 0.5]


# --- artifacts --------------------------------------------------------------------------------------


def dump(bundle: Bundle, key: bytes) -> tuple[bytes, str]:
    buffer = io.BytesIO()
    joblib.dump(bundle, buffer, compress=3)
    data = buffer.getvalue()
    return data, hmac.new(key, data, hashlib.sha256).hexdigest()


def load(data: bytes, signature: str, key: bytes) -> Bundle:
    """joblib files can run code when loaded, so the signature is checked first."""
    if not hmac.compare_digest(hmac.new(key, data, hashlib.sha256).hexdigest(), signature or ""):
        raise ValueError("Model artifact signature mismatch")
    return joblib.load(io.BytesIO(data))
