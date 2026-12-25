"""Measures the anomaly detectors on synthetic logs whose injected activity is known.

    python -m scripts.benchmark_unsupervised

Training uses the oldest part of each run, which contains no injected activity; testing uses the rest.
The data is synthetic, so the figures show that the pipeline works, not how it will do on real traffic.
"""
import json
import tempfile
from datetime import UTC, datetime, timedelta
from pathlib import Path
from zoneinfo import ZoneInfo

import numpy as np
import pandas as pd
from sklearn.metrics import average_precision_score, precision_recall_fscore_support, roc_auc_score

from app.detection.engine import COLUMNS, to_frame
from app.ingestion.parsers import parse_file
from app.ml.features import build_features
from app.ml.pipeline import score, train
from scripts.generate_samples import Generator

SEEDS = range(1, 11)
END = datetime(2026, 12, 1, 23, 30, tzinfo=UTC)
FILES = {"auth.log": "auth", "access.log": "access", "firewall.log": "firewall", "application.jsonl": "json",
         "sso_logins.csv": "csv"}
OUT = Path(__file__).resolve().parents[1] / "ml_reports" / "unsupervised_synthetic.json"


def dataset(seed: int) -> tuple[pd.DataFrame, np.ndarray]:
    g = Generator(seed, END, 21)
    g.normal()
    g.scenarios()
    with tempfile.TemporaryDirectory() as tmp:
        g.write(Path(tmp))
        events = [e for name, fmt in FILES.items()
                  for _, e, _ in parse_file(Path(tmp) / name, fmt, ZoneInfo("UTC"), END, 16384) if e]
    rows = [(i, *(getattr(e, c) for c in COLUMNS[1:])) for i, e in enumerate(sorted(events, key=lambda e: e.ts))]
    x = build_features(to_frame(rows), 60)
    truth = np.zeros(len(x), dtype=bool)
    ips, starts = x.index.get_level_values("src_ip"), x.index.get_level_values("window_start")
    for label in g.labels:
        truth |= ((ips == label["src_ip"]) & (starts <= pd.Timestamp(label["end"]))
                  & (starts + pd.Timedelta(hours=1) > pd.Timestamp(label["start"])))
    return x, truth


def main() -> None:
    results: dict[str, list] = {"isolation_forest": [], "local_outlier_factor": []}
    windows = positives = 0
    for seed in SEEDS:
        x, truth = dataset(seed)
        starts = x.index.get_level_values("window_start")
        split = pd.Timestamp(END - timedelta(days=6))
        fit, test, y = x[starts < split], x[starts >= split], truth[starts >= split]
        assert not truth[starts < split].any(), "training period must not contain injected activity"
        bundle, threshold, _ = train(fit, window_minutes=60, seed=42)
        scored = score(bundle, test, threshold)
        lof = -bundle.lof.score_samples(bundle.transform(test))
        for name, values, flags in (
            ("isolation_forest", scored["score"].to_numpy(float), scored["is_anomaly"].to_numpy(bool)),
            ("local_outlier_factor", lof, scored["lof_agrees"].to_numpy(bool)),
        ):
            precision, recall, f1, _ = precision_recall_fscore_support(y, flags, average="binary", zero_division=0)
            results[name].append([precision, recall, f1, roc_auc_score(y, values), average_precision_score(y, values)])
        windows, positives = windows + len(y), positives + int(y.sum())
    names = ("precision", "recall", "f1", "roc_auc", "average_precision")
    report = {
        "id": "unsupervised_synthetic", "title": "Anomaly detectors on synthetic logs",
        "dataset": f"{len(SEEDS)} generated log sets with known injected activity",
        "caveat": "Synthetic data. The injected activity is easier to separate than real attacks, so expect lower "
                  "figures on production logs.",
        "test_rows": windows, "positives": positives, "threshold": "98th percentile of training scores",
        "models": [{"name": model, **{n: round(float(v), 3) for n, v in zip(names, np.mean(runs, axis=0), strict=True)}}
                   for model, runs in results.items()],
    }
    OUT.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
