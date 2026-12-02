"""Optional VirusTotal enrichment with explicit attribution and safe fallbacks."""
from __future__ import annotations

import base64
import hashlib
import os
import time
from datetime import datetime, timezone
from typing import Any

import requests

API_ROOT = "https://www.virustotal.com/api/v3"
TIMEOUT = (3, 10)
_CACHE: dict[str, tuple[float, dict]] = {}
_CACHE_TTL_SECONDS = int(os.getenv("VIRUSTOTAL_CACHE_TTL_SECONDS", "3600"))


def _disabled(reason: str) -> dict:
    return {"enabled": False, "provider": "VirusTotal", "status": reason,
            "checked_at": datetime.now(timezone.utc).isoformat()}


def _identifier(target: str, target_type: str) -> str:
    if target_type == "url":
        return base64.urlsafe_b64encode(target.encode("utf-8")).decode("ascii").rstrip("=")
    return target


def _get_json(path: str, api_key: str) -> dict | None:
    key = hashlib.sha256(f"{api_key}:{path}".encode()).hexdigest()
    cached = _CACHE.get(key)
    if cached and cached[0] > time.time():
        return cached[1]

    response = None
    for attempt in range(2):
        try:
            response = requests.get(
                f"{API_ROOT}{path}",
                headers={"x-apikey": api_key},
                timeout=TIMEOUT,
            )
            if response.status_code == 429 and attempt == 0:
                time.sleep(1)
                continue
            if response.status_code >= 500 and attempt == 0:
                time.sleep(1)
                continue
            break
        except requests.RequestException:
            if attempt == 0:
                time.sleep(1)
                continue
            return None

    if response is None or not response.ok:
        return None
    try:
        payload = response.json()
    except ValueError:
        return None
    _CACHE[key] = (time.time() + _CACHE_TTL_SECONDS, payload)
    return payload


def lookup(target: str, target_type: str) -> dict:
    """Return VirusTotal verdict data when a backend API key is configured."""
    api_key = os.getenv("VIRUSTOTAL_API_KEY", "").strip()
    if os.getenv("VIRUSTOTAL_ENABLED", "1") != "1":
        return _disabled("disabled")
    if not api_key:
        return _disabled("not_configured")

    kind = "urls" if target_type == "url" else "ip_addresses"
    path = f"/{kind}/{_identifier(target, target_type)}"
    payload = _get_json(path, api_key)
    if not payload:
        return {"enabled": True, "provider": "VirusTotal", "status": "unavailable",
                "checked_at": datetime.now(timezone.utc).isoformat()}

    attributes: dict[str, Any] = payload.get("data", {}).get("attributes", {})
    stats = attributes.get("last_analysis_stats", {})
    return {
        "enabled": True,
        "provider": "VirusTotal",
        "status": "ok",
        "malicious": int(stats.get("malicious", 0)),
        "suspicious": int(stats.get("suspicious", 0)),
        "harmless": int(stats.get("harmless", 0)),
        "undetected": int(stats.get("undetected", 0)),
        "permalink": attributes.get("permalink") or payload.get("data", {}).get("links", {}).get("self"),
        "scan_date": attributes.get("last_analysis_date"),
        "checked_at": datetime.now(timezone.utc).isoformat(),
    }
