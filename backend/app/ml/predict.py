"""Lazy classifier loading for the URL phishing model."""
from __future__ import annotations

import json
from functools import lru_cache
from pathlib import Path

import joblib

from .features import FEATURE_NAMES, feature_vector

MODEL_DIR = Path(__file__).resolve().parents[2] / "models"
MODEL_PATH = MODEL_DIR / "phishing_model.joblib"
METRICS_PATH = MODEL_DIR / "metrics.json"


@lru_cache(maxsize=1)
def _load_model():
    if not MODEL_PATH.exists():
        return None, None
    model = joblib.load(MODEL_PATH)
    metrics = json.loads(METRICS_PATH.read_text(encoding="utf-8")) if METRICS_PATH.exists() else {}
    return model, metrics


def model_info() -> dict:
    _, metrics = _load_model()
    return {
        "available": MODEL_PATH.exists(),
        "version": metrics.get("model_version"),
        "dataset": metrics.get("dataset", {}).get("name"),
        "metrics": metrics.get("test_metrics"),
    }


def predict_url(url: str) -> dict:
    """Return a conservative phishing probability, or an unavailable marker."""
    model, metrics = _load_model()
    if model is None:
        return {"available": False, "phishing_probability": None, "label": "unavailable", "model_version": None}

    vector = feature_vector(url)
    probability = float(model.predict_proba([vector])[0][1])
    label = "phishing" if probability >= 0.5 else "legitimate"
    return {
        "available": True,
        "phishing_probability": round(probability, 4),
        "label": label,
        "model_version": metrics.get("model_version"),
        "features": dict(zip(FEATURE_NAMES, vector)),
    }
