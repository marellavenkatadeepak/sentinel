import json, os
from datetime import datetime, timezone
from fastapi import FastAPI, Depends, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from sqlalchemy.orm import Session
from .analyzer import analyze_url, analyze_ip
from .db import SessionLocal, Scan, init_db
from .schemas import ScanRequest

app = FastAPI(title="Sentinel Threat Intelligence API", version="1.0.0", description="Explainable URL and IP risk triage for learning and defensive security.")
origins = os.getenv("CORS_ORIGINS", "http://localhost:5173").split(",")
app.add_middleware(CORSMiddleware, allow_origins=[x.strip() for x in origins], allow_credentials=True, allow_methods=["*"], allow_headers=["*"])

@app.on_event("startup")
def startup(): init_db()

def get_db():
    db = SessionLocal()
    try: yield db
    finally: db.close()

@app.get("/api/health")
def health(): return {"status": "ok", "service": "sentinel-api", "timestamp": datetime.now(timezone.utc).isoformat()}

@app.post("/api/scan")
def create_scan(payload: ScanRequest, db: Session = Depends(get_db)):
    try:
        result = analyze_url(payload.target) if payload.target_type == "url" else analyze_ip(payload.target)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc))
    row = Scan(target=result["target"], target_type=result["target_type"], severity=result["severity"], risk_score=result["risk_score"], verdict=result["verdict"], signals=json.dumps(result["signals"]))
    db.add(row); db.commit(); db.refresh(row)
    result["id"] = row.id
    result["created_at"] = row.created_at.isoformat()
    return result

@app.get("/api/scans")
def list_scans(limit: int = 50, db: Session = Depends(get_db)):
    rows = db.query(Scan).order_by(Scan.created_at.desc()).limit(max(1, min(limit, 200))).all()
    return [{"id": r.id, "target": r.target, "target_type": r.target_type, "severity": r.severity, "risk_score": r.risk_score, "verdict": r.verdict, "signals": json.loads(r.signals), "created_at": r.created_at.isoformat()} for r in rows]

@app.get("/api/stats")
def stats(db: Session = Depends(get_db)):
    rows = db.query(Scan).all()
    return {"total_scans": len(rows), "critical": sum(r.severity == "critical" for r in rows), "high": sum(r.severity == "high" for r in rows), "medium": sum(r.severity == "medium" for r in rows), "low": sum(r.severity == "low" for r in rows), "recent_scans": [{"id": r.id, "target": r.target, "severity": r.severity, "risk_score": r.risk_score, "created_at": r.created_at.isoformat()} for r in sorted(rows, key=lambda x: x.created_at, reverse=True)[:5]]}

@app.delete("/api/scans/{scan_id}")
def delete_scan(scan_id: int, db: Session = Depends(get_db)):
    row = db.query(Scan).filter(Scan.id == scan_id).first()
    if not row: raise HTTPException(status_code=404, detail="Scan not found")
    db.delete(row); db.commit(); return {"deleted": True, "id": scan_id}
