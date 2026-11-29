# Sentinel — Threat Intelligence & Phishing Triage

Sentinel is a defensive-security portfolio project for triaging suspicious URLs and IP addresses. It combines explainable URL heuristics, IP address classification, a FastAPI service, persistent scan history, and a React analytics dashboard.

> **Safety and accuracy:** Sentinel does not visit submitted URLs, execute files, scan ports, or establish connections to submitted IPs. Its URL score is a heuristic triage signal, not a malware verdict. IP analysis currently classifies address properties only; it does not claim reputation or maliciousness. A low score does not prove an indicator is safe.

## Features
- URL analysis: HTTP, URL length, user-info `@`, IP-host URLs, known shorteners, suspicious terms, punycode, unusual ports, deep subdomains and brand-like hostname signals.
- IP analysis: IPv4/IPv6 parsing and public/private/loopback/multicast/reserved classification.
- Severity labels and explainable signals.
- Scan history stored in SQLite by default; configure PostgreSQL with `DATABASE_URL` for deployment.
- Dashboard with counts, severity distribution, scan history and deletion.
- API docs at `/docs`.

## Requirements
- Python 3.11+
- Node.js 20+ (recommended)
- npm

## Run locally (Windows PowerShell)
### 1. Backend
```powershell
cd backend
python -m venv .venv
.venv\Scripts\Activate.ps1
pip install -r requirements.txt
Copy-Item .env.example .env
uvicorn app.main:app --reload --port 8000
```
API: http://localhost:8000  
Interactive API docs: http://localhost:8000/docs

### 2. Frontend (new terminal)
```powershell
cd frontend
Copy-Item .env.example .env
npm install
npm run dev
```
Open http://localhost:5173.

## Run tests
From `backend` with its virtual environment active:
```powershell
pytest -q
```

## API
- `GET /api/health` — health check
- `POST /api/scan` — `{ "target": "https://example.com", "target_type": "url" }` or `{ "target": "8.8.8.8", "target_type": "ip" }`
- `GET /api/scans?limit=50` — scan history
- `GET /api/stats` — dashboard counts
- `DELETE /api/scans/{id}` — delete a scan

## Deployment
### Backend on Render
1. Push this repository to GitHub.
2. Create a PostgreSQL database on Render or Neon and copy its connection string.
3. Create a Render Web Service from the repository. Set root directory to `backend`, environment to Docker, and use `backend/Dockerfile`.
4. Set `DATABASE_URL` to the PostgreSQL connection string. Set `CORS_ORIGINS` to your deployed frontend origin, e.g. `https://your-app.vercel.app`.
5. Deploy and verify `/api/health`.

### Frontend on Vercel
1. Import the repository into Vercel.
2. Set root directory to `frontend` and framework preset to Vite.
3. Set `VITE_API_URL` to your deployed backend URL, without a trailing slash.
4. Deploy. Add the final Vercel origin to backend `CORS_ORIGINS` and redeploy the backend.

## Docker
From the project root:
```bash
docker compose up --build
```
The API runs on port 8000. For the browser frontend, run its Vite dev server separately as described above.

## Roadmap
- Trusted threat-intelligence provider integration with explicit source attribution and API-key protection.
- Real trained classifier using a documented, licensed phishing dataset and a reproducible evaluation report.
- Domain registration and DNS enrichment with safe timeouts and provider rate limits.
- Authentication, role-based access, audit log and exportable incident reports.
- CI pipeline, frontend tests and deployment smoke tests.

## Portfolio description (use only after you have run and verified it)
Built Sentinel, a defensive threat-triage dashboard using React, TypeScript, FastAPI and SQLAlchemy. Implemented explainable URL risk heuristics, IPv4/IPv6 classification, severity scoring, persistent scan history, REST APIs and dashboard analytics. Designed the analysis flow to avoid visiting or executing submitted indicators.
