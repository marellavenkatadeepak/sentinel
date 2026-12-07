from fastapi.testclient import TestClient
from sqlalchemy import inspect

import app.main as main_module
from app.db import Base, engine
from conftest import auth_headers, client, register


def test_lifespan_creates_database_schema():
    Base.metadata.drop_all(bind=engine)
    with TestClient(main_module.app):
        assert inspect(engine).has_table("users")
        assert inspect(engine).has_table("scans")
        assert inspect(engine).has_table("audit_logs")


def test_vercel_rewrite_preserves_original_path():
    test_client = client()
    response = test_client.get("/api/index?__vercel_path=api/health&probe=1")
    assert response.status_code == 200
    assert response.json()["status"] == "ok"


def test_protected_endpoints_require_auth():
    test_client = client()
    assert test_client.get("/api/scans").status_code == 401
    assert test_client.get("/api/stats").status_code == 401
    assert test_client.post("/api/scan", json={"target": "https://example.com"}).status_code == 401
    assert test_client.get("/api/health").status_code == 200


def test_register_login_and_authenticated_scan(monkeypatch):
    monkeypatch.setattr(main_module.domain_intel, "analyze_domain", lambda url: {"enabled": False, "status": "disabled"})
    monkeypatch.setattr(main_module.threat_intel, "lookup", lambda target, kind: {"enabled": False, "status": "not_configured"})

    test_client = client()
    account = register(test_client, "analyst@example.com", "Alex Analyst")
    assert account["user"]["role"] == "admin"

    login = test_client.post("/api/auth/login/json", json={"email": "analyst@example.com", "password": "supersecret1"})
    assert login.status_code == 200
    token = login.json()["access_token"]

    profile = test_client.get("/api/auth/me", headers=auth_headers(token))
    assert profile.json()["email"] == "analyst@example.com"

    scan = test_client.post("/api/scan", headers=auth_headers(token), json={
        "target": "https://secure-account-verify.example.com/login", "target_type": "url",
    })
    assert scan.status_code == 201, scan.text
    body = scan.json()
    assert 0 <= body["risk_score"] <= 100
    assert body["ml"]["available"] is True
    assert body["id"] > 0

    scans = test_client.get("/api/scans", headers=auth_headers(token))
    assert [item["id"] for item in scans.json()] == [body["id"]]
    stats = test_client.get("/api/stats", headers=auth_headers(token))
    assert stats.json()["total_scans"] == 1

    detail = test_client.get(f"/api/scans/{body['id']}", headers=auth_headers(token))
    assert detail.json()["target"] == body["target"]

    report = test_client.get(f"/api/scans/{body['id']}/report.pdf", headers=auth_headers(token))
    assert report.status_code == 200
    assert report.headers["content-type"] == "application/pdf"
    assert report.content.startswith(b"%PDF")


def test_scans_are_private_per_user(monkeypatch):
    monkeypatch.setattr(main_module.domain_intel, "analyze_domain", lambda url: {"enabled": False, "status": "disabled"})
    monkeypatch.setattr(main_module.threat_intel, "lookup", lambda target, kind: {"enabled": False, "status": "not_configured"})

    test_client = client()
    first = register(test_client, "owner@example.com", "Owner")
    second = register(test_client, "other@example.com", "Other")
    scan = test_client.post("/api/scan", headers=auth_headers(first["access_token"]),
                            json={"target": "8.8.8.8", "target_type": "ip"})
    scan_id = scan.json()["id"]

    assert test_client.get(f"/api/scans/{scan_id}", headers=auth_headers(second["access_token"])).status_code == 404
    assert test_client.get(f"/api/scans/{scan_id}/report.pdf", headers=auth_headers(second["access_token"])).status_code == 404
    assert test_client.get("/api/scans", headers=auth_headers(second["access_token"])).json() == []
    assert test_client.delete(f"/api/scans/{scan_id}", headers=auth_headers(second["access_token"])).status_code == 404


def test_admin_audit_log(monkeypatch):
    monkeypatch.setattr(main_module.domain_intel, "analyze_domain", lambda url: {"enabled": False, "status": "disabled"})
    monkeypatch.setattr(main_module.threat_intel, "lookup", lambda target, kind: {"enabled": False, "status": "not_configured"})

    test_client = client()
    admin = register(test_client, "admin@example.com", "Admin")
    analyst = register(test_client, "viewer@example.com", "Viewer")

    assert test_client.get("/api/audit", headers=auth_headers(analyst["access_token"])).status_code == 403
    test_client.post("/api/scan", headers=auth_headers(admin["access_token"]), json={"target": "https://example.com"})

    audit = test_client.get("/api/audit", headers=auth_headers(admin["access_token"]))
    assert audit.status_code == 200
    actions = [item["action"] for item in audit.json()]
    assert "account.registered" in actions
    assert "scan.created" in actions


def test_enrichment_adds_attributed_signals(monkeypatch):
    test_client = client()
    account = register(test_client, "enrich@example.com", "Enrich")

    monkeypatch.setattr(main_module.domain_intel, "analyze_domain", lambda url: {
        "enabled": True, "domain": "example.com", "status": "ok", "domain_age_days": 4,
    })
    monkeypatch.setattr(main_module.threat_intel, "lookup", lambda target, kind: {
        "enabled": True, "provider": "VirusTotal", "status": "ok", "malicious": 3,
        "suspicious": 1, "checked_at": "2026-01-01T00:00:00+00:00",
    })

    response = test_client.post("/api/scan", headers=auth_headers(account["access_token"]),
                                json={"target": "https://example.com", "enrich": True})
    body = response.json()
    assert any("VirusTotal" in signal for signal in body["signals"])
    assert any("registered" in signal for signal in body["signals"])
    assert body["threat_intel"]["provider"] == "VirusTotal"
    assert body["domain_intel"]["domain_age_days"] == 4


def test_security_headers_are_set():
    test_client = client()
    response = test_client.get("/api/health")
    assert response.status_code == 200
    assert response.headers["x-content-type-options"] == "nosniff"
    assert response.headers["x-frame-options"] == "DENY"
    assert response.headers["referrer-policy"] == "no-referrer"
    assert response.headers["permissions-policy"] == "camera=(), microphone=(), geolocation=()"


def test_auth_rate_limit_returns_429(monkeypatch):
    from app import ratelimit

    ratelimit.LIMITER.reset()
    monkeypatch.setenv("RATE_LIMIT_AUTH", "2")
    test_client = client()
    payload = {"email": "nobody@example.com", "password": "wrong-password"}
    for _ in range(2):
        assert test_client.post("/api/auth/login/json", json=payload).status_code == 401
    blocked = test_client.post("/api/auth/login/json", json=payload)
    assert blocked.status_code == 429
    assert "retry-after" in blocked.headers
    ratelimit.LIMITER.reset()


def test_login_sets_httponly_cookies_and_cookie_auth_works():
    test_client = client()
    register(test_client, "cookie@example.com")
    test_client.cookies.clear()

    response = test_client.post("/api/auth/login/json", json={"email": "cookie@example.com", "password": "supersecret1"})
    assert response.status_code == 200
    set_cookie = " ".join(response.headers.get_list("set-cookie"))
    assert "sentinel_token=" in set_cookie
    assert "HttpOnly" in set_cookie
    assert "sentinel_csrf=" in set_cookie

    me = test_client.get("/api/auth/me")
    assert me.status_code == 200
    assert me.json()["email"] == "cookie@example.com"


def test_cookie_mutations_require_csrf_header():
    test_client = client()
    register(test_client, "csrf@example.com")
    blocked = test_client.post("/api/auth/logout")
    assert blocked.status_code == 403
    assert "CSRF" in blocked.json()["detail"]

    csrf = test_client.cookies.get("sentinel_csrf")
    assert csrf
    ok = test_client.post("/api/auth/logout", headers={"X-CSRF-Token": csrf})
    assert ok.status_code == 200
    assert test_client.get("/api/auth/me").status_code == 401


def test_cross_origin_writes_are_rejected():
    test_client = client()
    response = test_client.post(
        "/api/auth/login/json",
        json={"email": "nobody@example.com", "password": "wrong-password"},
        headers={"Origin": "https://evil.example"},
    )
    assert response.status_code == 403


def test_rate_limiter_counters_are_shared_across_instances():
    from app import ratelimit

    ratelimit.LIMITER.reset()
    first = ratelimit.RateLimiter()
    second = ratelimit.RateLimiter()
    first.configure(engine)
    second.configure(engine)
    key = "shared:counter"
    assert first.allow(key, 2, 60) == (True, 0)
    assert second.allow(key, 2, 60) == (True, 0)
    allowed, retry_after = first.allow(key, 2, 60)
    assert allowed is False
    assert retry_after >= 1
    ratelimit.LIMITER.reset()
