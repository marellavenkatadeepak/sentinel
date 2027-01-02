# Sentinel URL Phishing Model Card

## Model

`models/phishing_model.joblib` is a scikit-learn `RandomForestClassifier` trained to estimate the probability that a URL is phishing. The deployed service calls `app.ml.predict.predict_url()` and blends the probability with deterministic URL heuristics. The ML result is always shown with its model version and is never presented as proof of compromise.

## Dataset

- **Name:** UCI Phishing Websites
- **DOI:** [10.24432/C51W2X](https://doi.org/10.24432/C51W2X)
- **Source:** <https://archive.ics.uci.edu/dataset/327/phishing+websites>
- **License:** CC BY 4.0
- **Rows:** 11,055
- **Features in source:** 30
- **Features used:** 10 URL-derived features
- **Raw file:** `backend/data/training_dataset.arff`

The source dataset was collected from PhishTank archive, MillerSmiles archive and Google search operators. Training is fully reproducible with `python -m ml.train` from `backend`.

## Why only 10 features

Several source features require visiting the page, reading WHOIS/RDAP, or querying third-party reputation services. Sentinel deliberately does not fetch submitted URLs. The model therefore uses only features that can be extracted safely from the URL string:

`having_IP_Address`, `URL_Length`, `Shortining_Service`, `having_At_Symbol`, `double_slash_redirecting`, `Prefix_Suffix`, `having_Sub_Domain`, `port`, `HTTPS_token`, `Abnormal_URL`.

Each feature follows the dataset encoding: `1` = legitimate, `0` = suspicious, `-1` = phishing. The target is remapped to `1` = phishing for probability calibration.

## Evaluation

The split is stratified, 80/20, with random seed `42`. Exact metrics are written to `backend/models/metrics.json` during training. See that file for accuracy, precision, recall, F1, ROC-AUC and the confusion matrix.

### Threshold sensitivity

[Validation sweep and grouped stress test](thresholds.md) compares five cutoffs, reproduces the original confusion matrix and checks whether the classifier recognizes unseen feature patterns. The API continues to blend the forest score with its existing heuristics.

## Limitations

- The model sees the URL string only; it cannot inspect page content, TLS certificates, DNS records or external reputation feeds.
- A low probability does not prove a URL is safe. VirusTotal and DNS/RDAP enrichment are optional and shown separately when available.
- The model is a triage aid for defensive security research, not an autonomous blocking decision.
