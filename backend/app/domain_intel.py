"""DNS and RDAP enrichment for URL targets.

This module resolves DNS metadata only. It never fetches the submitted URL and
never connects to any port on the submitted host.
"""
from __future__ import annotations

import ipaddress
from datetime import datetime, timezone
from urllib.parse import urlparse

import dns.resolver
import requests
import tldextract

_extract = tldextract.TLDExtract(suffix_list_urls=())
RDAP_URL = "https://rdap.org/domain/{domain}"
RDAP_TIMEOUT = (3, 5)
DNS_LIFETIME = 2.0
RECORD_TYPES = ("A", "AAAA", "NS", "MX")


def _empty(domain: str, status: str) -> dict:
    return {"enabled": True, "domain": domain, "status": status,
            "checked_at": datetime.now(timezone.utc).isoformat()}


def _rdap_events(raw: dict) -> dict:
    result = {}
    for event in raw.get("events", []):
        action = str(event.get("eventAction", "")).lower()
        date = event.get("eventDate")
        if "registration" in action:
            result["registration_date"] = date
        elif "expiration" in action:
            result["expiration_date"] = date
    for entity in raw.get("entities", []):
        for item in entity.get("vcardArray", [None, []])[1]:
            if len(item) >= 4 and item[0] == "fn":
                result["registrar"] = item[3]
                break
        if "registrar" in result:
            break
    return result


def analyze_domain(url: str) -> dict:
    parsed = urlparse(url if "://" in url else "http://" + url)
    host = (parsed.hostname or "").lower().rstrip(".")
    if not host:
        return _empty("", "invalid_host")

    try:
        ipaddress.ip_address(host)
        return {"enabled": False, "domain": host, "status": "ip_target",
                "checked_at": datetime.now(timezone.utc).isoformat()}
    except ValueError:
        pass

    parts = _extract(host)
    domain = parts.registered_domain or host
    result = _empty(domain, "ok")
    records: dict[str, list[str]] = {}
    resolver = dns.resolver.Resolver()
    resolver.lifetime = DNS_LIFETIME

    for record_type in RECORD_TYPES:
        try:
            answers = resolver.resolve(domain, record_type)
            records[record_type] = [str(item).rstrip(".") for item in answers][:5]
        except Exception:
            records[record_type] = []
    result["dns"] = records
    result["dns_status"] = "ok" if any(records.values()) else "unavailable"

    try:
        response = requests.get(RDAP_URL.format(domain=domain), timeout=RDAP_TIMEOUT,
                                headers={"Accept": "application/rdap+json"})
        if response.ok:
            payload = response.json()
            info = _rdap_events(payload)
            result["registration"] = info
            result["rdap_status"] = "ok"
            registration = info.get("registration_date")
            if registration:
                try:
                    created = datetime.fromisoformat(str(registration).replace("Z", "+00:00"))
                    result["domain_age_days"] = max(0, (datetime.now(timezone.utc) - created).days)
                except ValueError:
                    pass
        else:
            result["rdap_status"] = f"http_{response.status_code}"
    except Exception:
        result["rdap_status"] = "unavailable"

    return result
