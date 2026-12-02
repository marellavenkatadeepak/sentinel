"""Export the trained Random Forest into a dependency-free JSON artifact.

The deployed API only needs arithmetic to evaluate the forest. Keeping sklearn,
scipy and numpy out of the production image makes cold starts much smaller while
preserving the exact model that was evaluated in ``ml/train.py``.
"""
from __future__ import annotations

import json
from pathlib import Path

import joblib


def export_model(model_path: Path, output_path: Path, model_version: str) -> dict:
    model = joblib.load(model_path)
    trees = []
    for estimator in model.estimators_:
        tree = estimator.tree_
        totals = tree.value[:, 0, :].sum(axis=1)
        probabilities = tree.value[:, 0, 1] / totals
        trees.append(
            {
                "f": [int(value) for value in tree.feature],
                "t": [round(float(value), 6) for value in tree.threshold],
                "l": [int(value) for value in tree.children_left],
                "r": [int(value) for value in tree.children_right],
                "v": [round(float(value), 6) for value in probabilities],
            }
        )

    payload = {
        "model_version": model_version,
        "n_estimators": len(trees),
        "trees": trees,
    }
    output_path.write_text(json.dumps(payload, separators=(",", ":")), encoding="utf-8")
    return {"trees": len(trees), "bytes": output_path.stat().st_size}


def main() -> None:
    backend = Path(__file__).resolve().parents[1]
    result = export_model(
        backend / "models" / "phishing_model.joblib",
        backend / "models" / "phishing_model.json",
        "url-rf-v1",
    )
    print(json.dumps(result))


if __name__ == "__main__":
    main()
