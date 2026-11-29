import pytest
from app.analyzer import analyze_url, analyze_ip

def test_http_url_gets_signal():
    result = analyze_url("http://example.com/login")
    assert result["risk_score"] > 0
    assert any("HTTPS" in s for s in result["signals"])

def test_shortener_flagged():
    result = analyze_url("https://bit.ly/abc")
    assert result["risk_score"] >= 18

def test_invalid_url_rejected():
    with pytest.raises(ValueError): analyze_url("not a url with spaces")

def test_private_ip():
    result = analyze_ip("192.168.1.10")
    assert result["verdict"] == "non_public_address"

def test_invalid_ip_rejected():
    with pytest.raises(ValueError): analyze_ip("999.1.1.1")
