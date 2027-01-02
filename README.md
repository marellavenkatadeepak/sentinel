# Sentinel — Threat Intelligence & Phishing Triage

[![CI](https://github.com/marellavenkatadeepak/sentinel/actions/workflows/ci.yml/badge.svg)](https://github.com/marellavenkatadeepak/sentinel/actions/workflows/ci.yml)
[![Python](https://img.shields.io/badge/python-3.11%20%7C%203.12-3776AB?logo=python&logoColor=white)](https://www.python.org/)
[![React](https://img.shields.io/badge/React-19-61DAFB?logo=react&logoColor=black)](https://react.dev/)
[![scikit-learn](https://img.shields.io/badge/scikit--learn-1.9-F7931E?logo=scikit-learn&logoColor=white)](https://scikit-learn.org/)
[![License](https://img.shields.io/badge/license-MIT-green)](LICENSE)

Sentinel is a defensive-security platform for triaging suspicious **URLs and IP addresses**. It blends explainable URL heuristics with a **trained URL-only phishing classifier**, optional **VirusTotal** and **DNS/RDAP** enrichment, analyst accounts with audit logging, PDF incident reports, and a React analytics dashboard.

**Live demo:** [sentinel-green-tau.vercel.app](https://sentinel-green-tau.vercel.app)  
**API health:** [sentinel-api-weld.vercel.app/api/health](https://sentinel-api-weld.vercel.app/api/health)  
**Database:** Neon PostgreSQL (`aws-ap-southeast-1`)

> **Safety and accuracy:** Sentinel does **not** visit submitted URLs, execute files, scan ports, or connect to submitted IPs. Its score is a triage signal, not a malware verdict. IP analysis classifies address properties only and does not claim reputation. A low score does not prove an indicator is safe.

---

## Threshold and generalization experiments

[Compare five cutoffs and five grouped folds](backend/docs/thresholds.md) · [Raw results](backend/docs/thresholds.json)

On 2,211 held-out examples, raising the cutoff from 0.50 to 0.55 avoided 16 false alarms and missed 16 additional phishing cases. The separate grouped check shows where recall drops on unseen feature patterns.

## Screenshots

![Sentinel analyst dashboard with eight simulated scans](docs/screenshots/sentinel-dashboard.jpg)

This local preview uses synthetic scans. The [model evaluation](backend/models/metrics.json) uses a separate held-out sample of 2,211 URLs.

| Actual label | Flagged | Cleared |
| --- | ---: | ---: |
| Phishing | 818 | 162 |
| Legitimate | 401 | 830 |

The classifier caught 818 of 980 phishing URLs (83.47% recall). Of 1,219 alerts, 401 were false alarms (67.10% precision). A cleared URL can still be dangerous. Use the score to prioritize review. See the [model card](backend/docs/model_card.md) for the ten URL features and limitations.

---

## Table of Contents

- [Screenshots](#screenshots)
- [Features](#features)
- [Tech Stack](#tech-stack)
- [Architecture](#architecture)
- [Machine Learning Model](#machine-learning-model)
- [Repository Layout](#repository-layout)
- [Prerequisites](#prerequisites)
- [Quick Start](#quick-start)
- [Configuration](#configuration)
- [API Reference](#api-reference)
- [Testing](#testing)
- [Docker](#docker)
- [CI/CD & Dependency Automation](#cicd--dependency-automation)
- [Deployment](#deployment)
- [Limitations & Responsible Use](#limitations--responsible-use)
- [Work Log](#work-log)
- [License](#license)

---

## Features

### Analysis

- **Explainable URL heuristics:** scheme, URL length, user-info `@`, IP-host URLs, known shorteners, suspicious terms, punycode, unusual ports, deep subdomains and brand-like hostname signals.
- **Trained phishing classifier:** scikit-learn Random Forest trained on the UCI Phishing Websites dataset using only features derivable safely from a URL string. Model version and probability are returned with every scan.
- **IP address triage:** address class, scope (private/loopback/link-local/reserved), version and structural properties — never a live connection.
- **Blended risk score:** deterministic heuristics and the ML probability are combined into a single 0–100 risk score with a severity band, and each contributing signal is listed.

### Enrichment (optional)

- **VirusTotal reputation** for URLs and IPs when `VIRUSTOTAL_API_KEY` is set — with caching, timeouts, attributed signals and a clean `not_configured` fallback.
- **DNS enrichment:** `A` / `AAAA` / `NS` / `MX` lookups with short timeouts.
- **RDAP domain intelligence:** registration-age and registrar data.
- Sentinel never fetches the submitted page itself.

### Analyst workflow

- **Accounts:** bcrypt password hashing, httpOnly cookie sessions with CSRF protection, role-based admin access. Bearer tokens remain supported for API clients.
- **First-user admin:** the first registered account becomes an administrator; later accounts are analysts.
- **Per-user history:** scans are private to their owner.
- **Audit log:** admin-only view of security-relevant actions.
- **PDF incident reports:** professional report for any saved scan, including signals, model output and enrichment evidence.
- **Dashboard:** authentication, severity analytics, scan history, enrichment details, PDF download, deletion and admin audit view.

### Production plumbing

- Vercel serverless deployment with Neon PostgreSQL.
- Dockerfile with a non-root user and health check.
- Docker Compose for local runs.
- GitHub Actions CI and Dependabot.

---

## Tech Stack

### Backend

| Package | Version | Role |
|---|---|---|
| `fastapi` | 0.115.6 | REST API framework |
| `uvicorn` | 0.55.0 | ASGI server |
| `SQLAlchemy` | 2.1.9 | ORM and persistence |
| `pydantic` | 2.10.4 | Request/response models |
| `python-dotenv` | 1.0.1 | `.env` loading |
| `python-multipart` | 0.0.20 | Form login parsing |
| `requests` | 2.32.3 | VirusTotal HTTP client |
| `urllib3` | 2.2.3 | HTTP transport |
| `psycopg2-binary` | 2.9.10 | PostgreSQL driver |
| `dnspython` | 2.9.2 | DNS lookups |
| `tldextract` | 5.1.3 | Registrable-domain parsing |
| `reportlab` | 4.2.5 | PDF report generation |
| `bcrypt` | 5.0.0 | Password hashing |
| `PyJWT` | 2.10.1 | Access tokens |

### ML / development

| Package | Version | Role |
|---|---|---|
| `scikit-learn` | 1.9.1 | Model training and evaluation |
| `joblib` | 1.4.2 | Training artifact serialization |
| `pytest` | 8.3.4 | Test runner |
| `httpx` | 0.29.0 | Test client transport |

Runtime: **Python 3.12** on Vercel (`.python-version`), Python 3.11+ locally.

### Frontend

| Package | Resolved version | Role |
|---|---|---|
| `react` / `react-dom` | 19.x | UI runtime |
| `vite` | 8.x | Build tool and dev server |
| `typescript` | 7.x | Type checking |
| `recharts` | 3.11.3 | Analytics charts |
| `lucide-react` | 1.84.0 | Icons |
| `@vitejs/plugin-react` | 6.x | React plugin |

Runtime: **Node.js 20+**, npm 10+.

Interface: built on the Vantage instrument theme from Together AI's Hallmark skill (Geologica, hairline frames with corner ticks, one lime signal for findings), with layout patterns referenced from the Kombai Gallery dashboard and form collections.

### Infrastructure

- **Vercel** — Python serverless API + static Vite dashboard.
- **Neon PostgreSQL** — managed database.
- **GitHub Actions** — CI (tests, model artifact verification, frontend build).
- **Dependabot** — pip, npm and GitHub Actions updates.

---

## Architecture

```text
React + Vite dashboard
        │
        │ JWT-authenticated JSON API (httpOnly cookie or bearer)
        ▼
FastAPI service ── SQLAlchemy ── SQLite (local) / PostgreSQL (Neon, Render)
        │
        ├── URL heuristics + Random Forest classifier
        ├── optional VirusTotal reputation
        ├── DNS + RDAP domain intelligence
        └── PDF report generation
```

The backend is stateless apart from the database, so it runs on Vercel Functions, Render, or any container platform. The frontend is a static Vite build suitable for Vercel.

---

## Machine Learning Model

| Property | Value |
|---|---|
| Dataset | [UCI Phishing Websites](https://archive.ics.uci.edu/dataset/327/phishing+websites), DOI `10.24432/C51W2X`, CC BY 4.0 |
| Rows | 11,055 |
| Features used | 10 URL-derived columns only (matches what the deployed API can inspect without visiting a page) |
| Algorithm | `RandomForestClassifier(n_estimators=300, max_depth=12, min_samples_leaf=2, class_weight="balanced_subsample")` |
| Split | Stratified 80/20, seed `42` |
| Accuracy | 0.7454 |
| Precision | 0.6710 |
| Recall | 0.8347 |
| F1 | 0.7440 |
| ROC-AUC | 0.8343 |

**Artifacts**

- `backend/models/phishing_model.json` — dependency-free runtime forest.
- `backend/models/phishing_model.joblib` — training artifact.
- `backend/models/metrics.json` — evaluation output.
- [`backend/docs/model_card.md`](backend/docs/model_card.md) — full model card.

The model intentionally favors recall for defensive triage, which produces false positives. It is blended with deterministic heuristics so analysts can see why an indicator scored the way it did.

### Reproduce training

From `backend`:

```powershell
python -m ml.train
```

The dataset is checked in under `backend/data/`; if it is missing, the training script downloads it from UCI.

---

## Repository Layout

```text
backend/
  api/index.py          Vercel Python serverless entrypoint
  app/
    main.py             FastAPI routes, auth, middleware
    analyzer.py         URL/IP heuristics and risk scoring
    auth.py             Registration, login, JWT, roles
    db.py               SQLAlchemy engine, models, bootstrap
    domain_intel.py     DNS + RDAP enrichment
    threat_intel.py     Optional VirusTotal client + cache
    reports.py          PDF incident report generation
    schemas.py          Pydantic models
    ml/
      features.py       URL-only feature extraction
      predict.py        Runtime forest evaluation
  data/                 UCI training dataset and attribution
  docs/model_card.md    Model documentation
  ml/
    train.py            Reproducible training + evaluation
    export_model.py     Export to dependency-free JSON
  models/               Runtime forest, joblib artifact, metrics
  tests/                Pytest suite (21 tests)
  requirements.txt
  requirements-dev.txt
  vercel.json
  Dockerfile
frontend/
  src/                  React dashboard
.github/
  workflows/ci.yml
  dependabot.yml
docker-compose.yml
render.yaml
```

---

## Prerequisites

| Requirement | Version |
|---|---|
| Python | 3.11+ (3.12 recommended) |
| Node.js | 20+ |
| npm | 10+ |
| PostgreSQL | Optional — SQLite is the local default |
| VirusTotal API key | Optional — enables reputation enrichment |

---

## Quick Start

### 1. Backend

```powershell
cd backend
python -m venv .venv
.venv\Scripts\Activate.ps1
pip install -r requirements.txt
Copy-Item .env.example .env
uvicorn app.main:app --reload --port 8000
```

- API: <http://localhost:8000>
- Interactive docs: <http://localhost:8000/docs>

The first account registered becomes an administrator. Later accounts are analysts. Set `SENTINEL_REGISTRATION_ENABLED=0` after creating the accounts you need.

For tests or model training, install the development dependencies instead:

```powershell
pip install -r requirements-dev.txt
```

### 2. Frontend

```powershell
cd frontend
Copy-Item .env.example .env
npm install
npm run dev
```

Open <http://localhost:5173>.

---

## Configuration

### Backend (`backend/.env`)

| Variable | Default | Purpose |
|---|---|---|
| `DATABASE_URL` | `sqlite:///./sentinel.db` | SQLAlchemy connection string |
| `CORS_ORIGINS` | `http://localhost:5173` | Comma-separated frontend origins |
| `SENTINEL_SECRET_KEY` | dev value | JWT signing key — use a long random value in production |
| `ACCESS_TOKEN_EXPIRE_MINUTES` | `120` | Token lifetime |
| `SENTINEL_REGISTRATION_ENABLED` | `1` | `1` allows new accounts, `0` disables |
| `VIRUSTOTAL_API_KEY` | — | Optional reputation enrichment |
| `VIRUSTOTAL_ENABLED` | `1` | `0` disables enrichment even if a key exists |
| `VIRUSTOTAL_CACHE_TTL_SECONDS` | `3600` | Reputation cache lifetime |
| `RATE_LIMIT_AUTH` | `60` | Auth requests per IP per window (`0` disables) |
| `RATE_LIMIT_WINDOW_SECONDS` | `60` | Rate-limit window |

Generate a production secret:

```powershell
python -c "import secrets; print(secrets.token_urlsafe(48))"
```

### Frontend (`frontend/.env`)

| Variable | Purpose |
|---|---|
| `VITE_API_URL` | Public backend URL, no trailing slash |

Never commit `.env` files or API keys. Only `.env.example` is tracked.

---

## API Reference

### Public

| Method | Endpoint | Purpose |
|---|---|---|
| `GET` | `/api/health` | Health check |
| `GET` | `/api/model` | Model availability, version, dataset and metrics |

### Authentication

| Method | Endpoint | Purpose |
|---|---|---|
| `POST` | `/api/auth/register` | `{ "email", "display_name", "password" }`; sets session cookies |
| `POST` | `/api/auth/login` | OAuth2 form login; sets session cookies |
| `POST` | `/api/auth/login/json` | JSON login; sets session cookies |
| `POST` | `/api/auth/logout` | Clear the session cookies |
| `GET` | `/api/auth/me` | Current analyst |

Browser requests authenticate with the httpOnly session cookie and send `X-CSRF-Token` (read from the readable CSRF cookie) on unsafe methods. API clients may instead send `Authorization: Bearer <token>`.

### Authenticated scans and reports

| Method | Endpoint | Purpose |
|---|---|---|
| `POST` | `/api/scan` | Analyze a URL or IP |
| `GET` | `/api/scans?limit=50` | Your scan history |
| `GET` | `/api/scans/{id}` | Full saved result |
| `GET` | `/api/scans/{id}/report.pdf` | PDF incident report |
| `DELETE` | `/api/scans/{id}` | Delete your scan |
| `GET` | `/api/stats` | Dashboard counts and recent scans |
| `GET` | `/api/audit` | Admin-only audit log |

### Example

```powershell
$token = (Invoke-RestMethod -Method Post -Uri http://localhost:8000/api/auth/login/json `
  -ContentType application/json -Body '{"email":"you@example.com","password":"your-password"}').access_token

Invoke-RestMethod -Method Post -Uri http://localhost:8000/api/scan `
  -Headers @{ Authorization = "Bearer $token" } -ContentType application/json `
  -Body '{"target":"https://secure-account-verify.example.com/login","target_type":"url"}'
```

---

## Testing

```powershell
cd backend
.venv\Scripts\python.exe -m pytest -q
```

The suite covers URL/IP heuristics, ML feature encoding and artifacts, authentication, protected endpoints, per-user scan privacy, enrichment attribution, PDF generation and admin audit access.

Current status: **21 passed**.

Frontend verification:

```powershell
cd frontend
npm run build
```

This runs TypeScript checking and a production Vite build.

---

## Docker

```bash
docker compose up --build
```

The API listens on port `8000`. SQLite data is stored in the `sentinel_data` volume at `/data/sentinel.db`. Run the Vite dev server separately for the browser UI, or deploy the static build.

---

## CI/CD & Dependency Automation

`.github/workflows/ci.yml` runs on every push and pull request to `main`:

1. **Backend** — install `requirements-dev.txt`, verify the model artifact, run `pytest -q`.
2. **Frontend** — `npm ci`, then `npm run build` (TypeScript + Vite).

Dependabot checks **pip** and **npm** weekly and **GitHub Actions** monthly.

---

## Deployment

The production deployment uses **Neon PostgreSQL**, a **Vercel Python function** for the API, and a **Vercel static Vite build** for the dashboard.

### Verified production deployment

| Component | URL |
|---|---|
| Dashboard | https://sentinel-green-tau.vercel.app |
| API | https://sentinel-api-weld.vercel.app |
| Health | https://sentinel-api-weld.vercel.app/api/health |
| Database | Neon project `sentinel` (`aws-ap-southeast-1`) |

### 1. Database on Neon

1. Create a PostgreSQL project and database in Neon.
2. Copy the pooled connection string.
3. Use it as `DATABASE_URL`, keeping the provider's SSL requirements.
4. Create the schema once from `backend` with the production URL loaded:

```powershell
python -c "from app.db import init_db; init_db()"
```

### 2. Backend on Vercel

1. Import the repository and set the project root to `backend`.
2. Vercel detects Python 3.12 from `.python-version` and uses `api/index.py`; `vercel.json` rewrites all paths to it.
3. Add production environment variables: `DATABASE_URL`, `SENTINEL_SECRET_KEY`, `CORS_ORIGINS`, `VIRUSTOTAL_ENABLED`, `SENTINEL_REGISTRATION_ENABLED`.
4. Deploy. `backend/vercel.json` rewrites all paths to the function, and ASGI middleware restores the original path from the `__vercel_path` query parameter — required because Vercel's internal rewrite replaces the request path.
5. Verify `GET /api/health` and `GET /api/model`, then register the first analyst account (it becomes an administrator).
6. Optionally set `VIRUSTOTAL_API_KEY` and `SENTINEL_REGISTRATION_ENABLED=0` after creating accounts.

The backend can alternatively run as a Docker service on Render using `render.yaml`: root directory `backend`, Docker environment, same variables.

### 3. Frontend on Vercel

1. Import the repository as a second Vercel project.
2. Root directory `frontend`, framework preset **Vite**.
3. Set `VITE_API_URL` to the deployed backend URL.
4. Deploy, then add the final Vercel origin to backend `CORS_ORIGINS` and redeploy the backend.

---

## Limitations & Responsible Use

Full threat model, implemented controls and residual risks: [`SECURITY.md`](SECURITY.md).

- The classifier uses **URL-only features** and cannot inspect page content, TLS certificates or live reputation by itself.
- VirusTotal and RDAP results are third-party data and may be incomplete, rate-limited or stale.
- The dashboard is an analyst aid, **not an autonomous blocking system**.
- Only scan indicators you are authorized to investigate.
- The dashboard uses httpOnly, SameSite=Lax session cookies proxied same-origin, with double-submit CSRF protection; bearer tokens remain available for API clients. There is no server-side session revocation beyond expiry.

---

## Work Log

| Milestone | Summary |
|---|---|
| Heuristic engine | Explainable URL/IP rules with blended 0–100 risk score |
| ML pipeline | Reproducible Random Forest on UCI Phishing Websites; dependency-free JSON runtime |
| Enrichment | Optional VirusTotal with caching and clean fallbacks; DNS + RDAP lookups |
| Analyst platform | bcrypt/JWT auth, first-user admin, per-user history, audit log |
| Reporting | PDF incident reports per saved scan |
| Frontend | React dashboard with analytics, history, enrichment detail and admin view |
| Deployment | Vercel Python 3.12 API + Vite frontend + Neon PostgreSQL, verified end-to-end |
| CI/CD | GitHub Actions tests/model checks/build, Dependabot |
| Dependency modernization | SQLAlchemy 2.1.9 (psycopg2 URL normalization), bcrypt 5, uvicorn 0.55, Recharts 3, lucide-react 1.84; all tests and builds green |
| Bundle optimization | Split React, Recharts and icons into separate chunks; every production asset is now below the 500 kB warning threshold |
| Security hardening | Added API/frontend security headers, per-IP auth rate limiting and a threat-model doc; removed demo accounts from production |
| Distributed rate limiting | Moved auth limit counters into a shared `rate_limit_counters` table so all serverless instances enforce one budget, with an in-process fallback |
| Cookie sessions | Moved dashboard auth from `localStorage` to httpOnly, SameSite=Lax cookies proxied same-origin, with double-submit CSRF headers and origin checks |
| Interface redesign | Rebuilt auth and dashboard in the Vantage instrument system: Geologica, hairline frames with corner ticks, one lime signal, sentence-case labels, numbers-led stat row and responsive nav |
| Final QA | Re-ran the 21-test suite, corrected the documented test count, confirmed the CI build is green, and re-verified live health, dashboard rendering and security headers |
| Accessibility/SEO | Wrapped the sign-in screen in a `main` landmark and added a meta description; Lighthouse now reports 100 accessibility, 100 best practices and 100 SEO |
| Social previews | Added Open Graph and Twitter card metadata with the sign-in screenshot so shared demo links render a real preview; verified live |

---

## Portfolio Description

Built **Sentinel**, a defensive threat-triage platform using React, TypeScript, FastAPI, SQLAlchemy and scikit-learn. Implemented explainable URL/IP risk scoring, a reproducible phishing classifier trained on the UCI dataset, optional VirusTotal and DNS/RDAP enrichment, JWT analyst accounts, per-user history, audit logging, PDF incident reports, Docker deployment, a Vercel serverless API backed by Neon PostgreSQL, and GitHub Actions CI. Designed the analysis flow to avoid visiting or executing submitted indicators.

---

## Related Projects

Part of a three-project portfolio:

- [CodeLens](https://codelens-rosy.vercel.app) — AI-assisted static code review.
- [CloudPulse](https://cloudpulse-inky.vercel.app) — synthetic uptime, latency and incident monitoring.

---

## License

MIT — see [LICENSE](LICENSE).

## Social sign-in

[Google and GitHub configuration](backend/SOCIAL_LOGIN.md)
