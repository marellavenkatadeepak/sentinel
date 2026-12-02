# Training data attribution

`training_dataset.arff` is the **Phishing Websites** dataset from the UCI Machine Learning Repository.

- **Authors:** Rami M. Mohammad, Fadi Thabtah, Lee McCluskey
- **DOI:** [10.24432/C51W2X](https://doi.org/10.24432/C51W2X)
- **Source:** <https://archive.ics.uci.edu/dataset/327/phishing+websites>
- **License:** CC BY 4.0
- **Instances:** 11,055
- **Features:** 30 integer-encoded features

The dataset was collected mainly from the PhishTank archive, MillerSmiles archive and Google search operators. Sentinel uses a URL-derived subset of the columns; see `backend/docs/model_card.md` for the exact feature list and evaluation method.

The file is kept in the repository so training and tests are reproducible without a network download. The training script downloads it automatically if the file is absent.
