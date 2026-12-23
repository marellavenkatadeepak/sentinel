from app.ml.features import FEATURE_NAMES, extract_features, feature_vector
from app.ml.predict import model_info, predict_url


def test_features_use_dataset_encoding():
    features = extract_features("http://192.168.1.1:8080/login@phish.example.com")
    assert set(features) == set(FEATURE_NAMES)
    assert features["having_IP_Address"] in {-1, 1}
    assert features["having_At_Symbol"] == -1
    assert features["port"] == -1
    assert len(feature_vector("https://example.com")) == len(FEATURE_NAMES)


def test_model_artifact_and_metrics_exist():
    info = model_info()
    assert info["available"] is True
    assert info["version"] == "url-rf-v1"
    assert info["dataset"] == "UCI Phishing Websites"
    assert info["metrics"]["roc_auc"] > 0.8


def test_prediction_is_bounded_and_reproducible():
    first = predict_url("https://paypal-verify.example.com/login")
    second = predict_url("https://paypal-verify.example.com/login")
    assert first == second
    assert 0 <= first["phishing_probability"] <= 1
    assert first["label"] in {"phishing", "legitimate"}
    assert first["model_version"] == "url-rf-v1"


def test_inference_cache_contains_only_vectors_and_resets_on_reload():
    from app.ml.predict import _load_model

    _load_model.cache_clear()
    first = predict_url("https://example.org/a")
    second = predict_url("https://example.org/b")
    assert first == second
    score = _load_model()[0]["score"]
    assert score.cache_info().hits == 1
    assert score.cache_info().maxsize == 1024
    _load_model.cache_clear()
    assert predict_url("https://example.org/a") == first
    assert _load_model()[0]["score"].cache_info().hits == 0
