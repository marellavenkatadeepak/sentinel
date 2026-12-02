"""URL-only feature extraction aligned with the UCI Phishing Websites dataset.

The dataset encodes each feature as ``1`` (legitimate), ``0`` (suspicious) or
``-1`` (phishing). Only features that can be derived from a URL string are used,
so offline evaluation reflects what the deployed classifier can actually see.
"""
from __future__ import annotations

import ipaddress
import re
from urllib.parse import urlparse

SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "is.gd", "buff.ly",
    "ow.ly", "cutt.ly", "rebrand.ly", "s.id", "shorte.st",
}

FEATURE_NAMES = [
    "having_IP_Address",
    "URL_Length",
    "Shortining_Service",
    "having_At_Symbol",
    "double_slash_redirecting",
    "Prefix_Suffix",
    "having_Sub_Domain",
    "port",
    "HTTPS_token",
    "Abnormal_URL",
]

IPV4_RE = re.compile(r"(?:\d{1,3}\.){3}\d{1,3}")


def normalise_url(value: str) -> str:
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


def _is_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return bool(IPV4_RE.fullmatch(host) or IPV4_RE.search(host))


def extract_features(url: str) -> dict[str, int]:
    url = normalise_url(url)
    parsed = urlparse(url)
    host = (parsed.hostname or "").lower().rstrip(".")

    having_ip = -1 if _is_ip(host) else 1

    length = len(url)
    url_length = 1 if length < 54 else 0 if length <= 75 else -1

    shortener = -1 if host in SHORTENERS else 1
    at_symbol = -1 if "@" in url else 1

    # In a normal URL the scheme's ``//`` occurs at or before position 7.
    double_slash = -1 if url.rfind("//") > 7 else 1

    prefix_suffix = -1 if "-" in host else 1

    labels = [label for label in host.split(".") if label and label != "www"]
    if labels and len(labels[-1]) == 2:  # country-code TLD
        labels = labels[:-1]
    dot_count = max(0, len(labels) - 1)
    sub_domain = 1 if dot_count == 1 else 0 if dot_count == 2 else -1

    port = -1 if parsed.port and parsed.port not in {80, 443} else 1
    https_token = -1 if "https" in host else 1
    abnormal_url = -1 if "@" in url or having_ip == -1 else 1

    values = {
        "having_IP_Address": having_ip,
        "URL_Length": url_length,
        "Shortining_Service": shortener,
        "having_At_Symbol": at_symbol,
        "double_slash_redirecting": double_slash,
        "Prefix_Suffix": prefix_suffix,
        "having_Sub_Domain": sub_domain,
        "port": port,
        "HTTPS_token": https_token,
        "Abnormal_URL": abnormal_url,
    }
    return {name: int(values[name]) for name in FEATURE_NAMES}


def feature_vector(url: str) -> list[int]:
    features = extract_features(url)
    return [features[name] for name in FEATURE_NAMES]
