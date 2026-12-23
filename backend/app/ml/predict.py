"""Dependency-free inference for the exported URL phishing forest."""
from __future__ import annotations

import json
from functools import lru_cache
from pathlib import Path

from .features import FEATURE_NAMES, feature_vector

MODEL_DIR = Path(__file__).resolve().parents[2] / "models"
MODEL_PATH = MODEL_DIR / "phishing_model.json"
METRICS_PATH = MODEL_DIR / "metrics.json"


@lru_cache(maxsize=1)
def _load_model():
    if not MODEL_PATH.exists():
        return None, None
    payload = json.loads(MODEL_PATH.read_text(encoding="utf-8"))
    metrics = json.loads(METRICS_PATH.read_text(encoding="utf-8")) if METRICS_PATH.exists() else {}
    # Cache only encoded vectors, never raw URLs. Each model load owns its cache.
    @lru_cache(maxsize=1024)
    def score(vector: tuple[int, ...]) -> float:
        return sum(_tree_probability(tree, vector) for tree in payload["trees"]) / payload["n_estimators"]

    payload["score"] = score
    return payload, metrics


def model_info() -> dict:
    payload, metrics = _load_model()
    return {
        "available": payload is not None,
        "version": payload.get("model_version") if payload else None,
        "dataset": metrics.get("dataset", {}).get("name"),
        "metrics": metrics.get("test_metrics"),
        "trees": payload.get("n_estimators") if payload else 0,
    }


def _tree_probability(tree: dict, vector: tuple[int, ...]) -> float:
    node = 0
    features = tree["f"]
    while features[node] != -2:
        if vector[features[node]] <= tree["t"][node]:
            node = tree["l"][node]
        else:
            node = tree["r"][node]
    return tree["v"][node]


def predict_url(url: str) -> dict:
    """Return a conservative phishing probability, or an unavailable marker."""
    payload, metrics = _load_model()
    if payload is None:
        return {"available": False, "phishing_probability": None, "label": "unavailable", "model_version": None}

    vector = feature_vector(url)
    probability = payload["score"](tuple(vector))
    label = "phishing" if probability >= 0.5 else "legitimate"
    return {
        "available": True,
        "phishing_probability": round(probability, 4),
        "label": label,
        "model_version": payload.get("model_version"),
        "features": dict(zip(FEATURE_NAMES, vector)),
    }
