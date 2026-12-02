# Sentinel — Threat Intelligence & Phishing Triage

Sentinel is a defensive-security portfolio project for triaging suspicious URLs and IP addresses. It combines explainable URL heuristics, a trained URL-only phishing classifier, optional VirusTotal and DNS/RDAP enrichment, analyst accounts, audit logging, PDF incident reports, and a React analytics dashboard.

> **Safety and accuracy:** Sentinel does not visit submitted URLs, execute files, scan ports, or connect to submitted IPs. Its score is a triage signal, not a malware verdict. IP analysis classifies address properties only; it does not claim reputation or maliciousness. A low score does not prove an indicator is safe.

## What is implemented

- **Explainable URL analysis:** HTTP, URL length, user-info `@`, IP-host URLs, known shorteners, suspicious terms, punycode, unusual ports, deep subdomains and brand-like hostname signals.
- **Trained phishing classifier:** scikit-learn Random Forest trained on the UCI Phishing Websites dataset, using only features that can be derived safely from a URL string. Model version and probability are returned with every scan.
- **Optional threat intelligence:** VirusTotal URL/IP reputation when `VIRUSTOTAL_API_KEY` is configured, with caching, timeouts, attributed signals and a clean `not_configured` fallback.
- **DNS/RDAP enrichment:** A/AAAA/NS/MX lookups and registration-age checks with short timeouts. Sentinel never fetches the submitted page itself.
- **Analyst accounts:** bcrypt password hashing, JWT access tokens, role-based admin access, per-user scan history and an audit log.
- **PDF incident reports:** Download a professional report for any saved scan, including signals, model output and enrichment evidence.
- **Dashboard:** Authentication, severity analytics, scan history, enrichment details, PDF download, deletion and admin audit view.
- **Production plumbing:** Dockerfile with a non-root user and health check, Docker Compose, Render/Vercel deployment notes, GitHub Actions CI and Dependabot.

## Architecture

```text
React + Vite dashboard
        |
        | JWT-authenticated JSON API
        v
FastAPI service ── SQLAlchemy ── SQLite (local) / PostgreSQL (Neon or Render)
        |
        ├── URL heuristics + Random Forest classifier
        ├── optional VirusTotal reputation
        ├── DNS + RDAP domain intelligence
        └── PDF report generation
```

The backend is stateless apart from the database, so it can run on Render or any container platform. The frontend is a static Vite build suitable for Vercel.

## Model

- **Dataset:** [UCI Phishing Websites](https://archive.ics.uci.edu/dataset/327/phishing+websites), DOI `10.24432/C51W2X`, CC BY 4.0, 11,055 rows.
- **Features used:** 10 URL-derived columns only, so evaluation matches what the deployed API can inspect without visiting a page.
- **Algorithm:** `RandomForestClassifier(n_estimators=300, max_depth=12, min_samples_leaf=2, class_weight="balanced_subsample")`.
- **Split:** stratified 80/20, seed `42`.
- **Held-out metrics:** accuracy `0.7454`, precision `0.6710`, recall `0.8347`, F1 `0.7440`, ROC-AUC `0.8343`.
- **Artifacts:** `backend/models/phishing_model.json` is the dependency-free runtime forest; `backend/models/phishing_model.joblib` is the training artifact, `backend/models/metrics.json` holds evaluation output, and the full [model card](backend/docs/model_card.md) documents the method.

The model intentionally favors recall for defensive triage, which produces false positives. It is blended with deterministic heuristics so analysts can see why an indicator scored the way it did.

Reproduce training from `backend`:

```powershell
python -m ml.train
```

The dataset is checked in under `backend/data/`; if it is missing, the training script downloads it from UCI.

## Requirements

- Python 3.11+
- Node.js 20+
- npm
- Optional: PostgreSQL for production
- Optional: VirusTotal API key for reputation enrichment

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

API: <http://localhost:8000>  
Interactive docs: <http://localhost:8000/docs>

The first account registered becomes an administrator. Later accounts are analysts. Set `SENTINEL_REGISTRATION_ENABLED=0` after creating the accounts you need.

For tests or model training, install the development dependencies instead:

```powershell
pip install -r requirements-dev.txt
```

### 2. Frontend (new terminal)

```powershell
cd frontend
Copy-Item .env.example .env
npm install
npm run dev
```

Open <http://localhost:5173>.

## Environment variables

Backend (`backend/.env`):

| Variable | Purpose |
| --- | --- |
| `DATABASE_URL` | SQLite by default; use a PostgreSQL URL for Neon/Render |
| `CORS_ORIGINS` | Comma-separated frontend origins |
| `SENTINEL_SECRET_KEY` | JWT signing key; use a long random value in production |
| `ACCESS_TOKEN_EXPIRE_MINUTES` | Token lifetime, default `120` |
| `SENTINEL_REGISTRATION_ENABLED` | `1` or `0` |
| `VIRUSTOTAL_API_KEY` | Optional; leave blank to disable external reputation |
| `VIRUSTOTAL_ENABLED` | `1` by default; `0` disables even if a key exists |
| `VIRUSTOTAL_CACHE_TTL_SECONDS` | Reputation cache lifetime, default `3600` |

Frontend (`frontend/.env`):

| Variable | Purpose |
| --- | --- |
| `VITE_API_URL` | Public backend URL, without a trailing slash |

Never commit `.env` files or API keys.

## API

Public:

- `GET /api/health` — health check
- `GET /api/model` — model availability, version, dataset and metrics

Authentication:

- `POST /api/auth/register` — `{ "email", "display_name", "password" }`
- `POST /api/auth/login` — OAuth2 form login
- `POST /api/auth/login/json` — JSON login
- `GET /api/auth/me` — current analyst

Authenticated scans and reports:

- `POST /api/scan` — `{ "target": "https://example.com", "target_type": "url", "enrich": true }`
- `GET /api/scans?limit=50` — your scan history
- `GET /api/scans/{id}` — full saved result
- `GET /api/scans/{id}/report.pdf` — PDF incident report
- `DELETE /api/scans/{id}` — delete your scan
- `GET /api/stats` — dashboard counts and recent scans
- `GET /api/audit` — admin-only audit log

Example:

```powershell
$token = (Invoke-RestMethod -Method Post -Uri http://localhost:8000/api/auth/login/json `
  -ContentType application/json -Body '{"email":"you@example.com","password":"your-password"}').access_token

Invoke-RestMethod -Method Post -Uri http://localhost:8000/api/scan `
  -Headers @{ Authorization = "Bearer $token" } -ContentType application/json `
  -Body '{"target":"https://secure-account-verify.example.com/login","target_type":"url"}'
```

## Tests

```powershell
cd backend
.venv\Scripts\python.exe -m pytest -q
```

Current suite covers URL/IP heuristics, ML feature encoding and artifacts, authentication, protected endpoints, per-user scan privacy, enrichment attribution, PDF generation and admin audit access.

```powershell
cd frontend
npm run build
```

The build runs TypeScript checking and a production Vite build.

## Docker

```bash
docker compose up --build
```

The API listens on port `8000`. SQLite data is stored in the `sentinel_data` volume at `/data/sentinel.db`. For a browser frontend, run the Vite dev server separately or deploy the static build.

## Deployment

### Database on Neon

1. Create a PostgreSQL project and database in Neon.
2. Copy the pooled or direct connection string.
3. Use it as `DATABASE_URL`. Keep SSL requirements from the provider URL.

### Backend on Render

1. Create a Render Web Service from this GitHub repository.
2. Set the root directory to `backend` and choose the Docker environment.
3. Set `DATABASE_URL`, `CORS_ORIGINS`, and `SENTINEL_SECRET_KEY` in Render's secret environment variables.
4. Optionally set `VIRUSTOTAL_API_KEY`.
5. Deploy and verify `GET /api/health` and `GET /api/model`.

### Frontend on Vercel

1. Import this repository as a Vercel project.
2. Set the root directory to `frontend` and the framework preset to Vite.
3. Set `VITE_API_URL` to the deployed backend URL.
4. Deploy, then add the final Vercel origin to the backend `CORS_ORIGINS` and redeploy the backend.

## Limitations and responsible use

- The classifier uses URL-only features and cannot inspect page content, TLS certificates or live reputation by itself.
- VirusTotal and RDAP results are third-party data and may be incomplete, rate-limited or stale.
- The dashboard is an analyst aid, not an autonomous blocking system.
- Only scan indicators you are authorized to investigate.
- JWT tokens are stored in browser `localStorage` for this portfolio implementation; a production hardening step would use short-lived httpOnly cookies and CSRF protection.

## Project structure

```text
backend/
  app/            FastAPI app, auth, analyzer, enrichment, reports, ML helpers
  data/           UCI training dataset and attribution
  docs/           Model card
  ml/             Reproducible training script
  models/         Trained model and metrics
  tests/          Pytest suite
frontend/
  src/            React dashboard
.github/          CI and Dependabot
```

## Portfolio description

Built Sentinel, a defensive threat-triage platform using React, TypeScript, FastAPI, SQLAlchemy and scikit-learn. Implemented explainable URL/IP risk scoring, a reproducible phishing classifier trained on the UCI dataset, optional VirusTotal and DNS/RDAP enrichment, JWT analyst accounts, per-user history, audit logging, PDF incident reports, Docker deployment and GitHub Actions CI. Designed the analysis flow to avoid visiting or executing submitted indicators.
