"""Explainable URL and IP risk analysis. Heuristics are signals, not proof of compromise."""
from __future__ import annotations
import ipaddress
import math
import re
from urllib.parse import urlparse

from .ml.predict import predict_url

SHORTENERS = {"bit.ly", "tinyurl.com", "t.co", "goo.gl", "is.gd", "buff.ly", "ow.ly", "cutt.ly"}
SUSPICIOUS_WORDS = {"login", "verify", "account", "secure", "update", "wallet", "banking", "password", "signin", "confirm", "invoice"}
BRAND_WORDS = {"paypal", "microsoft", "apple", "google", "amazon", "netflix", "facebook", "instagram"}


def _normalise_url(value: str) -> str:
    value = value.strip()
    if not value:
        raise ValueError("URL cannot be empty")
    if not re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", value):
        value = "http://" + value
    parsed = urlparse(value)
    if not parsed.hostname or any(ch.isspace() for ch in parsed.hostname):
        raise ValueError("Please provide a valid URL or domain")
    if parsed.scheme not in {"http", "https"}:
        raise ValueError("Only HTTP and HTTPS URLs are supported")
    return value


def analyze_url(value: str) -> dict:
    url = _normalise_url(value)
    p = urlparse(url)
    host = (p.hostname or "").lower().rstrip(".")
    reasons: list[str] = []
    score = 0
    if p.scheme == "http":
        score += 12; reasons.append("Connection does not use HTTPS")
    if len(url) > 100:
        score += 10; reasons.append("Unusually long URL")
    if len(url) > 180:
        score += 8; reasons.append("Extremely long URL")
    if "@" in p.netloc:
        score += 25; reasons.append("@ symbol can disguise the actual destination")
    if re.search(r"\d+\.\d+\.\d+\.\d+", host):
        score += 25; reasons.append("URL uses an IP address instead of a domain")
    if host in SHORTENERS:
        score += 18; reasons.append("URL uses a public link-shortening service")
    if host.count("-") >= 2:
        score += 10; reasons.append("Domain contains multiple hyphens")
    if len(host.split(".")) >= 5:
        score += 10; reasons.append("Domain has an unusually deep subdomain structure")
    if host.startswith("xn--") or ".xn--" in host:
        score += 20; reasons.append("Internationalized/punycode domain may conceal lookalike characters")
    tokens = set(re.findall(r"[a-z]+", (host + " " + p.path + " " + p.query).lower()))
    matched = sorted(tokens & SUSPICIOUS_WORDS)
    if matched:
        score += min(24, 8 + 4 * (len(matched) - 1)); reasons.append("Contains credential or account-related terms: " + ", ".join(matched))
    brand_matches = sorted(w for w in BRAND_WORDS if w in host and not host.endswith(w + ".com") and host != w + ".com")
    if brand_matches:
        score += 22; reasons.append("Brand name appears in a non-official-looking hostname: " + ", ".join(brand_matches))
    if p.port and p.port not in {80, 443}:
        score += 8; reasons.append("Uses a non-standard web port")

    ml = predict_url(url)
    if ml["available"]:
        probability = ml["phishing_probability"]
        score += int(round(probability * 35))
        if probability >= 0.7:
            reasons.append(f"ML classifier assigned a high phishing probability ({probability:.0%}, {ml['model_version']})")
        elif probability >= 0.4:
            reasons.append(f"ML classifier assigned a moderate phishing probability ({probability:.0%}, {ml['model_version']})")
        elif probability <= 0.15:
            reasons.append(f"ML classifier assigned a low phishing probability ({probability:.0%}, {ml['model_version']})")

    score = min(score, 100)
    level = "critical" if score >= 75 else "high" if score >= 50 else "medium" if score >= 25 else "low"
    if not reasons:
        reasons.append("No obvious URL red flags were detected by the current rules")
    return {"target": value, "normalized_target": url, "target_type": "url", "risk_score": score,
            "severity": level, "verdict": "suspicious" if score >= 50 else "needs_review" if score >= 25 else "no_obvious_threat",
            "signals": reasons, "recommendation": "Do not enter credentials or download files until independently verified." if score >= 25 else "Still verify the sender and destination before trusting the link.",
            "disclaimer": "Explainable heuristics and a URL-only ML model provide triage signals, not proof of compromise. A low score does not prove a URL is safe.",
            "ml": {"available": ml["available"], "phishing_probability": ml["phishing_probability"],
                   "label": ml["label"], "model_version": ml["model_version"]}}


def analyze_ip(value: str) -> dict:
    raw = value.strip()
    try:
        ip = ipaddress.ip_address(raw)
    except ValueError as exc:
        raise ValueError("Enter a valid IPv4 or IPv6 address") from exc
    signals = []
    score = 0
    if ip.is_private:
        signals.append("Private address: not globally routable on the public internet")
    if ip.is_loopback:
        signals.append("Loopback address")
    if ip.is_multicast:
        signals.append("Multicast address")
    if ip.is_reserved:
        signals.append("Reserved address range")
        score += 15
    if ip.is_global:
        signals.append("Globally routable address; reputation must be checked against trusted threat feeds")
        score += 5
    severity = "high" if score >= 50 else "medium" if score >= 25 else "low"
    return {"target": raw, "normalized_target": str(ip), "target_type": "ip", "risk_score": score,
            "severity": severity, "verdict": "needs_external_reputation_check" if ip.is_global else "non_public_address",
            "signals": signals or ["No special address properties detected"],
            "recommendation": "Check this IP against trusted reputation feeds and your own network logs. Sentinel does not currently assert maliciousness from an IP alone.",
            "disclaimer": "IP classification is not a reputation verdict. No live threat-feed lookup was performed."}
