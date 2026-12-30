"""Sentinel Threat Intelligence API."""
from __future__ import annotations

import json
import os
from contextlib import asynccontextmanager
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import parse_qsl, urlencode

from dotenv import load_dotenv

load_dotenv(Path(__file__).resolve().parents[1] / ".env")

from fastapi import Depends, FastAPI, HTTPException, Request, Response, status
from fastapi.middleware.cors import CORSMiddleware
from fastapi.security import OAuth2PasswordRequestForm
from sqlalchemy.orm import Session

from . import passkeys, social, auth, domain_intel, ratelimit, reports, threat_intel
from .analyzer import analyze_ip, analyze_url
from .db import AuditLog, Scan, SessionLocal, User, engine, init_db
from .ml.predict import model_info
from .schemas import LoginRequest, RegisterRequest, ScanRequest, TokenResponse
from .security import CsrfMiddleware, SecurityHeadersMiddleware

@asynccontextmanager
async def lifespan(_: FastAPI):
    init_db()
    yield


class VercelRewritePathMiddleware:
    """Restore the original path that Vercel places in a rewrite query parameter."""

    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope["type"] == "http":
            pairs = parse_qsl(scope.get("query_string", b"").decode("latin-1"), keep_blank_values=True)
            original = None
            kept = []
            for key, value in pairs:
                if key == "__vercel_path":
                    original = value
                else:
                    kept.append((key, value))
            if original is not None:
                scope = dict(scope)
                scope["path"] = "/" + original.lstrip("/")
                scope["raw_path"] = scope["path"].encode("utf-8")
                scope["query_string"] = urlencode(kept).encode("latin-1")
        await self.app(scope, receive, send)


app = FastAPI(
    title="Sentinel Threat Intelligence API",
    version="2.0.0",
    description="Explainable URL and IP risk triage with optional ML and threat-intel enrichment.",
    lifespan=lifespan,
)

origins = [origin.strip().rstrip("/") for origin in os.getenv("CORS_ORIGINS", "http://localhost:5173").split(",") if origin.strip()]
app.add_middleware(
    CsrfMiddleware,
    auth_cookie=auth.ACCESS_COOKIE,
    csrf_cookie=auth.CSRF_COOKIE,
    allowed_origins=set(origins),
    exempt_paths={"/api/auth/login", "/api/auth/login/json", "/api/auth/register"},
)
app.add_middleware(
    CORSMiddleware,
    allow_origins=origins,
    allow_credentials=True,
    allow_methods=["GET", "POST", "DELETE", "OPTIONS"],
    allow_headers=["Authorization", "Content-Type"],
)
app.add_middleware(VercelRewritePathMiddleware)
app.add_middleware(SecurityHeadersMiddleware)
ratelimit.configure(engine)


def auth_rate_limit(request: Request) -> None:
    ratelimit.enforce_auth(request)


def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


def get_current_user(
    request: Request,
    token: str | None = Depends(auth.oauth2_scheme),
    db: Session = Depends(get_db),
) -> User:
    token = auth.token_from_request(request, token)
    if not token:
        raise HTTPException(status_code=401, detail="Not authenticated", headers={"WWW-Authenticate": "Bearer"})
    payload = auth.decode_access_token(token)
    user = db.query(User).filter(User.email == payload.get("sub"), User.is_active == 1).first()
    if not user:
        raise HTTPException(status_code=401, detail="Account not found or inactive", headers={"WWW-Authenticate": "Bearer"})
    return user


def require_admin(current_user: User = Depends(get_current_user)) -> User:
    if current_user.role != "admin":
        raise HTTPException(status_code=403, detail="Administrator role required")
    return current_user


def user_dict(user: User) -> dict:
    return {"id": user.id, "email": user.email, "display_name": user.display_name, "role": user.role}


def audit(db: Session, user: User | None, action: str, target: str | None = None, details: dict | None = None) -> None:
    db.add(AuditLog(user_id=user.id if user else None, action=action, target=target,
                    details=json.dumps(details) if details else None))
    db.commit()


def refresh_score(result: dict) -> None:
    score = int(max(0, min(100, result.get("risk_score", 0))))
    result["risk_score"] = score
    result["severity"] = "critical" if score >= 75 else "high" if score >= 50 else "medium" if score >= 25 else "low"
    result["verdict"] = "suspicious" if score >= 50 else "needs_review" if score >= 25 else "no_obvious_threat"


def enrich_result(result: dict, request: ScanRequest) -> dict:
    if not request.enrich:
        return result

    if result["target_type"] == "url":
        domain = domain_intel.analyze_domain(result["normalized_target"])
        result["domain_intel"] = domain
        age = domain.get("domain_age_days")
        if age is not None and age < 30:
            result["risk_score"] = min(100, result["risk_score"] + 12)
            result["signals"].append(f"Domain was registered only {age} days ago (RDAP)")

    intel = threat_intel.lookup(result["normalized_target"], result["target_type"])
    result["threat_intel"] = intel
    if intel.get("status") == "ok":
        malicious = int(intel.get("malicious", 0))
        suspicious = int(intel.get("suspicious", 0))
        if malicious:
            result["risk_score"] = min(100, result["risk_score"] + min(25, malicious * 5))
            result["signals"].append(f"VirusTotal: {malicious} engine(s) flagged this indicator as malicious")
        if suspicious:
            result["risk_score"] = min(100, result["risk_score"] + min(12, suspicious * 3))
            result["signals"].append(f"VirusTotal: {suspicious} engine(s) flagged this indicator as suspicious")

    refresh_score(result)
    if intel.get("status") == "ok" or (result.get("domain_intel") or {}).get("status") == "ok":
        result["disclaimer"] += " External enrichment is attributed above and can change as provider data changes."
    return result


def scan_dict(row: Scan, include_result: bool = False) -> dict:
    result = json.loads(row.result_json) if row.result_json else {
        "target": row.target, "target_type": row.target_type, "risk_score": row.risk_score,
        "severity": row.severity, "verdict": row.verdict, "signals": json.loads(row.signals),
    }
    base = {
        "id": row.id, "target": row.target, "target_type": row.target_type,
        "risk_score": row.risk_score, "severity": row.severity, "verdict": row.verdict,
        "signals": json.loads(row.signals), "created_at": row.created_at.isoformat(),
    }
    if include_result:
        base["result"] = result
    else:
        for key in ("ml", "threat_intel", "domain_intel", "normalized_target", "recommendation", "disclaimer"):
            if key in result:
                base[key] = result[key]
    return base


@app.get("/api/health")
def health():
    return {"status": "ok", "service": "sentinel-api", "version": app.version,
            "timestamp": datetime.now(timezone.utc).isoformat()}


@app.get("/api/model")
def model_metadata():
    return model_info()


@app.post("/api/auth/register", response_model=TokenResponse, dependencies=[Depends(auth_rate_limit)])
def register(request: RegisterRequest, response: Response, db: Session = Depends(get_db)):
    if os.getenv("SENTINEL_REGISTRATION_ENABLED", "1") != "1":
        raise HTTPException(status_code=403, detail="Registration is disabled")
    if db.query(User).filter(User.email == request.email).first():
        raise HTTPException(status_code=409, detail="An account with this email already exists")

    role = "admin" if db.query(User).count() == 0 else "analyst"
    user = User(email=request.email, display_name=request.display_name.strip(),
                hashed_password=auth.hash_password(request.password), role=role)
    db.add(user)
    db.commit()
    db.refresh(user)
    audit(db, user, "account.registered", request.email, {"role": role})
    token = auth.create_access_token(user.email, user.role)
    auth.set_auth_cookies(response, token)
    return {"access_token": token, "token_type": "bearer", "user": user_dict(user)}


@app.post("/api/auth/login", response_model=TokenResponse, dependencies=[Depends(auth_rate_limit)])
def login(response: Response, form: OAuth2PasswordRequestForm = Depends(), db: Session = Depends(get_db)):
    user = db.query(User).filter(User.email == form.username.strip().lower(), User.is_active == 1).first()
    if not user or not auth.verify_password(form.password, user.hashed_password):
        raise HTTPException(status_code=401, detail="Incorrect email or password", headers={"WWW-Authenticate": "Bearer"})
    user.last_login_at = datetime.now(timezone.utc)
    db.commit()
    audit(db, user, "account.login", user.email)
    token = auth.create_access_token(user.email, user.role)
    auth.set_auth_cookies(response, token)
    return {"access_token": token, "token_type": "bearer", "user": user_dict(user)}


@app.post("/api/auth/login/json", response_model=TokenResponse, dependencies=[Depends(auth_rate_limit)])
def login_json(response: Response, request: LoginRequest, db: Session = Depends(get_db)):
    return login(response=response, form=OAuth2PasswordRequestForm(username=request.email, password=request.password), db=db)


@app.post("/api/auth/logout")
def logout(response: Response):
    auth.clear_auth_cookies(response)
    return {"ok": True}


@app.get("/api/auth/me")
def me(current_user: User = Depends(get_current_user)):
    return user_dict(current_user)


@app.post("/api/scan", status_code=status.HTTP_201_CREATED)
def create_scan(request: ScanRequest, current_user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    try:
        result = analyze_url(request.target) if request.target_type == "url" else analyze_ip(request.target)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc

    try:
        result = enrich_result(result, request)
    except Exception:
        # Enrichment is best-effort; never lose the deterministic triage result.
        refresh_score(result)

    row = Scan(
        user_id=current_user.id, target=result["target"], target_type=result["target_type"],
        severity=result["severity"], risk_score=result["risk_score"], verdict=result["verdict"],
        signals=json.dumps(result["signals"]), result_json=json.dumps(result),
    )
    db.add(row)
    db.commit()
    db.refresh(row)
    audit(db, current_user, "scan.created", result["target"], {"scan_id": row.id, "severity": result["severity"]})
    result["id"] = row.id
    result["created_at"] = row.created_at.isoformat()
    return result


@app.get("/api/scans")
def list_scans(limit: int = 50, current_user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    rows = (db.query(Scan).filter(Scan.user_id == current_user.id)
            .order_by(Scan.created_at.desc()).limit(max(1, min(limit, 200))).all())
    return [scan_dict(row) for row in rows]


@app.get("/api/scans/{scan_id}")
def get_scan(scan_id: int, current_user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    row = db.query(Scan).filter(Scan.id == scan_id, Scan.user_id == current_user.id).first()
    if not row:
        raise HTTPException(status_code=404, detail="Scan not found")
    payload = scan_dict(row, include_result=True)
    payload["result"]["id"] = row.id
    payload["result"]["created_at"] = row.created_at.isoformat()
    return payload["result"]


@app.get("/api/scans/{scan_id}/report.pdf")
def download_report(scan_id: int, current_user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    row = db.query(Scan).filter(Scan.id == scan_id, Scan.user_id == current_user.id).first()
    if not row:
        raise HTTPException(status_code=404, detail="Scan not found")
    pdf = reports.build_report(scan_dict(row, include_result=True), current_user.display_name)
    audit(db, current_user, "report.downloaded", row.target, {"scan_id": scan_id})
    filename = f"sentinel-incident-{scan_id}.pdf"
    return Response(content=pdf, media_type="application/pdf",
                    headers={"Content-Disposition": f'attachment; filename="{filename}"'})


@app.delete("/api/scans/{scan_id}")
def delete_scan(scan_id: int, current_user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    row = db.query(Scan).filter(Scan.id == scan_id, Scan.user_id == current_user.id).first()
    if not row:
        raise HTTPException(status_code=404, detail="Scan not found")
    target = row.target
    db.delete(row)
    audit(db, current_user, "scan.deleted", target, {"scan_id": scan_id})
    return {"deleted": True, "id": scan_id}


@app.get("/api/stats")
def stats(current_user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    rows = db.query(Scan).filter(Scan.user_id == current_user.id).order_by(Scan.created_at.desc()).all()
    return {
        "total_scans": len(rows),
        "critical": sum(row.severity == "critical" for row in rows),
        "high": sum(row.severity == "high" for row in rows),
        "medium": sum(row.severity == "medium" for row in rows),
        "low": sum(row.severity == "low" for row in rows),
        "recent_scans": [scan_dict(row) for row in rows[:5]],
    }


@app.get("/api/audit")
def audit_log(limit: int = 50, admin: User = Depends(require_admin), db: Session = Depends(get_db)):
    rows = (db.query(AuditLog).order_by(AuditLog.created_at.desc())
            .limit(max(1, min(limit, 200))).all())
    return [{"id": row.id, "user_id": row.user_id, "action": row.action, "target": row.target,
             "details": row.details, "created_at": row.created_at.isoformat()} for row in rows]


social.install(app, get_db, get_current_user, auth_rate_limit)
passkeys.install(app, get_db, get_current_user, auth_rate_limit)
