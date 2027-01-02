# When does a higher phishing cutoff help?

**Keep 0.50 as the reference cutoff.** Raising it to 0.55 removed 16 false alarms at the cost of 16 additional missed phishing examples. Both settings made 563 errors. For a triage tool, the small precision gain alone is a weak reason to lose recall.

[Raw results](thresholds.json) · [Experiment](../ml/thresholds.py) · [Model card](model_card.md)

## Selecting a cutoff

The study uses the model’s ten URL features from the bundled UCI Phishing Websites data. Phishing is the positive class. The original stratified split (seed 42) kept 2,211 rows out of training. A second stratified split (seed 43) divided the remaining 8,844 rows into 7,075 training and 1,769 validation examples. The forest uses 300 trees and the same hyperparameters as [training](../ml/train.py).

On validation, choose the highest precision among cutoffs with at least 80% recall. The floor is an experimental assumption. At 0.65, the classifier missed 187 phishing examples and fell below it.

| Cutoff | Precision | Recall | F1 | False alarms | Misses |
| ---: | ---: | ---: | ---: | ---: | ---: |
| 0.35 | 63.57% | 90.82% | 0.748 | 408 | 72 |
| 0.45 | 67.85% | 85.08% | 0.755 | 316 | 117 |
| 0.50 | 68.17% | 84.69% | 0.755 | 310 | 120 |
| 0.55 | 68.44% | 83.80% | 0.753 | 303 | 127 |
| 0.65 | 70.90% | 76.15% | 0.734 | 245 | 187 |

## Original holdout after refitting on 8,844 rows

The script locks 0.55 before scoring the original test split. The 0.50 reference reproduces the [stored counts](../models/metrics.json). This is a comparison on the project’s previously reported holdout. It does not establish performance on newly collected websites.

| Cutoff | Precision | Recall | F1 | False alarms | Misses |
| ---: | ---: | ---: | ---: | ---: | ---: |
| 0.50 | 67.10% | 83.47% | 0.744 | 401 | 162 |
| 0.55 | 67.57% | 81.84% | 0.740 | 385 | 178 |

## What if a feature pattern is entirely new?

Only 401 distinct ten-feature vectors occur in development. Of the 2,211 test rows, 2,191 have a vector seen in development. Different URLs can have identical encodings, so this overlap alone does not demonstrate duplicate URLs.

As a stress test, five-fold GroupKFold keeps all copies of a vector in one fold within the development set. Each fold trains a fresh forest at the fixed 0.50 cutoff. The test rows stay outside this exercise.

| Fold | Actual phishing | Precision | Recall | F1 |
| ---: | ---: | ---: | ---: | ---: |
| 1 | 550 | 80.38% | 30.55% | 0.443 |
| 2 | 953 | 68.50% | 96.75% | 0.802 |
| 3 | 918 | 61.24% | 94.66% | 0.744 |
| 4 | 835 | 68.85% | 91.86% | 0.787 |
| 5 | 662 | 58.50% | 74.32% | 0.655 |

Pooled out-of-fold precision was 65.29% and recall was 82.13%. Fold 1 detected just 168 of 550 phishing examples. Large feature groups and uneven class mixes make the pooled figure a poor description of the weakest fold. This test separates encoded patterns only. A domain-disjoint or time-based study would require additional data.

## Reproduction

From **backend/** in a separate experiment environment, use scikit-learn 1.8.0, NumPy 2.3.5 and joblib, then run `python -m ml.thresholds`. The script reads the checked-in ARFF file and writes only **docs/thresholds.json**. The deployed model, production dependencies and heuristic risk blend remain unchanged.
