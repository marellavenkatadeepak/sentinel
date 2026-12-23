"""Offline evaluation of the shipped JSON model on the original stratified split."""
import json
import platform
import statistics
import timeit
import sklearn
from sklearn.model_selection import train_test_split
from sklearn.metrics import confusion_matrix, roc_auc_score, classification_report
from app.ml.predict import _load_model, _tree_probability
from app.ml.features import FEATURE_NAMES
from ml.train import DATASET_PATH, load_arff, SEED

def main():
    attributes, rows = load_arff(DATASET_PATH)
    indices = [attributes.index(k) for k in FEATURE_NAMES]
    x = [tuple(row[i] for i in indices) for row in rows]
    y = [int(row[attributes.index("Result")] == -1) for row in rows]
    train, test, _, truth = train_test_split(x, y, stratify=y, random_state=SEED, test_size=0.2)
    model, _ = _load_model()
    def baseline(v):
        return sum(_tree_probability(tree, v) for tree in model["trees"]) / model["n_estimators"]
    scores = list(map(model["score"], test))
    assert scores == list(map(baseline, test))
    labels = [int(p >= 0.5) for p in scores]
    seen = set(train)
    def cached_pass():
        model["score"].cache_clear()
        return list(map(model["score"], test))
    print(json.dumps({
        "python": platform.python_version(), "sklearn": sklearn.__version__,
        "test_rows": len(test), "unique_test_vectors": len(set(test)),
        "test_rows_seen_as_vectors_in_train": sum(v in seen for v in test),
        "confusion": confusion_matrix(truth, labels).tolist(),
        "roc_auc": roc_auc_score(truth, scores), "metrics": classification_report(truth, labels, output_dict=True),
        "median_seconds_five_passes": {
            "reference": statistics.median(timeit.repeat(lambda: list(map(baseline, test)), number=1, repeat=5)),
            "cached": statistics.median(timeit.repeat(cached_pass, number=1, repeat=5))},
        "exact_parity": True}, indent=2))

if __name__ == "__main__":
    main()
