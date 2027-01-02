"""Offline threshold study. Run python -m ml.thresholds from backend."""
import json
from pathlib import Path

import numpy as np
import sklearn
from sklearn.metrics import confusion_matrix, precision_score, recall_score, f1_score
from sklearn.ensemble import RandomForestClassifier
from sklearn.model_selection import GroupKFold, train_test_split
from ml.train import load_arff, FEATURE_NAMES, DATASET_PATH, SEED


def score(labels, probabilities, cutoff):
    predictions = probabilities >= cutoff
    tn, fp, fn, tp = confusion_matrix(labels, predictions).ravel().tolist()
    return dict(threshold=cutoff, tn=tn, fp=fp, fn=fn, tp=tp,
                precision=float(precision_score(labels, predictions)),
                recall=float(recall_score(labels, predictions)),
                f1=float(f1_score(labels, predictions)))


def main():
    columns, rows = load_arff(DATASET_PATH)
    x = np.array(rows)[:, [columns.index(k) for k in FEATURE_NAMES]]
    y = (np.array(rows)[:, columns.index("Result")] == -1).astype(int)
    dev, test, labels, actual = train_test_split(
        x, y, test_size=.2, random_state=SEED, stratify=y)
    train, validation, target, truth = train_test_split(
        dev, labels, test_size=.2, random_state=43, stratify=labels)
    model = RandomForestClassifier(n_estimators=300, max_depth=12,
        min_samples_leaf=2, class_weight="balanced_subsample",
        random_state=SEED, n_jobs=1)
    model.fit(train, target)
    probabilities = model.predict_proba(validation)[:, 1]
    grid = [score(truth, probabilities, k) for k in (.35, .45, .50, .55, .65)]
    eligible = [s for s in grid if s["recall"] >= .80]
    chosen = max(eligible or grid, key=lambda s: (
        s["precision"] if eligible else s["recall"], s["f1"]))["threshold"]
    # Lock the cutoff before refitting and evaluating on the original holdout.
    model.fit(dev, labels)
    probabilities = model.predict_proba(test)[:, 1]
    # Stress test within development data only. Identical encoded vectors
    # cannot cross folds. This is not a domain or time-based split.
    seen = set(map(tuple, dev))
    _, groups = np.unique(dev, axis=0, return_inverse=True)
    grouped = np.zeros(len(dev))
    folds = []
    for fit, check in GroupKFold(n_splits=5).split(dev, labels, groups):
        assert not set(groups[fit]).intersection(groups[check])
        model.fit(dev[fit], labels[fit])
        grouped[check] = model.predict_proba(dev[check])[:, 1]
        folds.append(score(labels[check], grouped[check], .50))
    report = dict(sklearn=sklearn.__version__, numpy=np.__version__,
                  train=len(train), validation=len(validation), test=len(test),
                  validation_grid=grid, selected=chosen,
                  final=score(actual, probabilities, chosen),
                  reference=score(actual, probabilities, .50),
                  shared_feature_rows=sum(tuple(r) in seen for r in test),
                  distinct_dev_vectors=len(seen), grouped_folds=folds,
                  pooled_grouped=score(labels, grouped, .50))
    output = json.dumps(report, indent=2) + "\n"
    Path("docs/thresholds.json").write_text(output, encoding="utf-8")
    print(output)


if __name__ == "__main__":
    main()
