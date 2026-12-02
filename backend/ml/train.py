"""Train and evaluate the URL-only phishing classifier.

Run from ``backend``::

    python -m ml.train

The UCI dataset is downloaded once to ``backend/data/training_dataset.arff``.
Only URL-derived columns are used so the reported metrics describe the same
feature set available to the deployed API.
"""
from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path
from urllib.request import urlretrieve

import joblib
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import accuracy_score, confusion_matrix, f1_score, precision_score, recall_score, roc_auc_score
from sklearn.model_selection import train_test_split

from app.ml.features import FEATURE_NAMES
from ml.export_model import export_model

BACKEND_DIR = Path(__file__).resolve().parents[1]
DATASET_URL = "https://archive.ics.uci.edu/ml/machine-learning-databases/00327/Training%20Dataset.arff"
DATASET_PATH = BACKEND_DIR / "data" / "training_dataset.arff"
MODEL_DIR = BACKEND_DIR / "models"
MODEL_PATH = MODEL_DIR / "phishing_model.joblib"
METRICS_PATH = MODEL_DIR / "metrics.json"
SEED = 42


def load_arff(path: Path):
    text = path.read_text(encoding="utf-8", errors="replace")
    attributes = []
    data_started = False
    rows = []
    for line in text.splitlines():
        stripped = line.strip()
        if stripped.lower().startswith("@attribute"):
            attributes.append(stripped.split()[1])
            continue
        if stripped.lower().startswith("@data"):
            data_started = True
            continue
        if data_started and stripped and not stripped.startswith("@"):
            rows.append([int(value) for value in stripped.split(",")])
    return attributes, rows


def main() -> None:
    DATASET_PATH.parent.mkdir(parents=True, exist_ok=True)
    if not DATASET_PATH.exists():
        print(f"Downloading dataset to {DATASET_PATH}")
        urlretrieve(DATASET_URL, DATASET_PATH)

    attributes, rows = load_arff(DATASET_PATH)
    indices = [attributes.index(name) for name in FEATURE_NAMES]
    label_index = attributes.index("Result")

    X = [[row[index] for index in indices] for row in rows]
    # UCI Result: 1 = legitimate, -1 = phishing. Model target: 1 = phishing.
    y = [1 if row[label_index] == -1 else 0 for row in rows]

    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=0.2, random_state=SEED, stratify=y
    )
    model = RandomForestClassifier(
        n_estimators=300,
        max_depth=12,
        min_samples_leaf=2,
        class_weight="balanced_subsample",
        random_state=SEED,
        n_jobs=-1,
    )
    model.fit(X_train, y_train)

    probabilities = model.predict_proba(X_test)[:, 1]
    predictions = (probabilities >= 0.5).astype(int)
    tn, fp, fn, tp = confusion_matrix(y_test, predictions).ravel()
    metrics = {
        "model_version": "url-rf-v1",
        "trained_at": datetime.now(timezone.utc).isoformat(),
        "algorithm": "RandomForestClassifier",
        "hyperparameters": {
            "n_estimators": 300,
            "max_depth": 12,
            "min_samples_leaf": 2,
            "class_weight": "balanced_subsample",
            "random_state": SEED,
        },
        "dataset": {
            "name": "UCI Phishing Websites",
            "doi": "10.24432/C51W2X",
            "url": "https://archive.ics.uci.edu/dataset/327/phishing+websites",
            "license": "CC BY 4.0",
            "rows": len(rows),
            "train_rows": len(X_train),
            "test_rows": len(X_test),
        },
        "features": FEATURE_NAMES,
        "test_metrics": {
            "accuracy": round(accuracy_score(y_test, predictions), 4),
            "precision": round(precision_score(y_test, predictions), 4),
            "recall": round(recall_score(y_test, predictions), 4),
            "f1": round(f1_score(y_test, predictions), 4),
            "roc_auc": round(roc_auc_score(y_test, probabilities), 4),
            "confusion_matrix": {"tn": int(tn), "fp": int(fp), "fn": int(fn), "tp": int(tp)},
        },
    }

    MODEL_DIR.mkdir(parents=True, exist_ok=True)
    joblib.dump(model, MODEL_PATH)
    METRICS_PATH.write_text(json.dumps(metrics, indent=2) + "\n", encoding="utf-8")
    export_model(MODEL_PATH, MODEL_DIR / "phishing_model.json", metrics["model_version"])
    print(json.dumps(metrics["test_metrics"], indent=2))
    print(f"Saved model to {MODEL_PATH}")


if __name__ == "__main__":
    main()
