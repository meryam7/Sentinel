"""Supervised experiment on NSL-KDD, a public labeled intrusion detection dataset.

    python -m scripts.benchmark_supervised [--data ./var/nsl-kdd]

Downloads the official train and test split, checks their SHA-256 and compares three classifiers. This is an
offline experiment: NSL-KDD features describe 1998 network connections, not the logs Sentinel imports,
so the application does not use these models for detection.
"""
import argparse
import hashlib
import json
import time
import urllib.request
from pathlib import Path

import pandas as pd
from sklearn.compose import ColumnTransformer
from sklearn.ensemble import HistGradientBoostingClassifier, RandomForestClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import average_precision_score, confusion_matrix, precision_recall_fscore_support, roc_auc_score
from sklearn.model_selection import train_test_split
from sklearn.pipeline import make_pipeline
from sklearn.preprocessing import OneHotEncoder, StandardScaler

BASE = "https://raw.githubusercontent.com/defcom17/NSL_KDD/master/"
SHA256 = {
    "KDDTrain+.txt": "1b86d2f957b33082081bba410fe129b475efebcc13c9014c3f447c8271aadf95",
    "KDDTest+.txt": "fa46b0935342616aa83b7c2578db355b6a7aaabbc492248172c7a1e8b7ab8f84",
}
CATEGORICAL = [1, 2, 3]
LABEL, DIFFICULTY = 41, 42
OUT = Path(__file__).resolve().parents[1] / "ml_reports" / "supervised_nsl_kdd.json"


def fetch(folder: Path, name: str) -> pd.DataFrame:
    path = folder / name
    if not path.exists():
        folder.mkdir(parents=True, exist_ok=True)
        with urllib.request.urlopen(BASE + name.replace("+", "%2B"), timeout=60) as response:  # noqa: S310
            path.write_bytes(response.read())
    digest = hashlib.sha256(path.read_bytes()).hexdigest()
    if digest != SHA256[name]:
        raise SystemExit(f"{name}: unexpected SHA-256 {digest}. Delete {path} and try again.")
    return pd.read_csv(path, header=None)


def split(df: pd.DataFrame) -> tuple[pd.DataFrame, pd.Series]:
    # The difficulty column was derived from other classifiers' results, so keeping it would leak the label.
    return df.drop(columns=[LABEL, DIFFICULTY]), (df[LABEL] != "normal").astype(int)


def main() -> None:
    p = argparse.ArgumentParser()
    p.add_argument("--data", type=Path, default=Path("var/nsl-kdd"))
    folder = p.parse_args().data
    train, test = fetch(folder, "KDDTrain+.txt"), fetch(folder, "KDDTest+.txt")
    x, y = split(train)
    x_test, y_test = split(test)
    x_fit, x_val, y_fit, y_val = train_test_split(x, y, test_size=0.2, stratify=y, random_state=42)
    numeric = [c for c in x.columns if c not in CATEGORICAL]
    unseen = sorted(set(test[LABEL]) - set(train[LABEL]))

    def encode() -> ColumnTransformer:
        return ColumnTransformer([("cat", OneHotEncoder(handle_unknown="ignore", sparse_output=False), CATEGORICAL),
                                  ("num", StandardScaler(), numeric)])

    models = {
        "logistic_regression": LogisticRegression(max_iter=1000),
        "random_forest": RandomForestClassifier(n_estimators=100, n_jobs=2, random_state=42),
        "gradient_boosting": HistGradientBoostingClassifier(random_state=42),
    }
    results = []
    for name, model in models.items():
        began = time.perf_counter()
        pipeline = make_pipeline(encode(), model).fit(x_fit, y_fit)
        row = {"name": name}
        for prefix, features, truth in (("validation_", x_val, y_val), ("", x_test, y_test)):
            probability = pipeline.predict_proba(features)[:, 1]
            flags = probability >= 0.5
            precision, recall, f1, _ = precision_recall_fscore_support(truth, flags, average="binary")
            row |= {f"{prefix}precision": round(precision, 3), f"{prefix}recall": round(recall, 3),
                    f"{prefix}f1": round(f1, 3), f"{prefix}roc_auc": round(roc_auc_score(truth, probability), 3),
                    f"{prefix}average_precision": round(average_precision_score(truth, probability), 3)}
        row["confusion_matrix"] = confusion_matrix(y_test, flags).tolist()
        results.append(row)
        print(f"{name}: {time.perf_counter() - began:.0f}s", flush=True)
    report = {
        "id": "supervised_nsl_kdd", "title": "Supervised classifiers on NSL-KDD",
        "dataset": "NSL-KDD, official KDDTrain+ and KDDTest+ split, normal against attack",
        "caveat": f"The test set contains {len(unseen)} attack types absent from training, which is why recall falls "
                  "well below the validation result. The data dates from 1998 and these models are not used on "
                  "imported logs.",
        "train_rows": len(x_fit), "test_rows": len(x_test), "positives": int(y_test.sum()), "threshold": "0.5",
        "models": results,
    }
    OUT.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
