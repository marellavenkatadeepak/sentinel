# Sentinel security model

Sentinel is a portfolio project, but it processes untrusted indicators and stores analyst accounts. This document records the controls that are implemented and the risks that remain.

## Threat model

The primary abuse cases are:

1. **Malicious indicator** — a submitted URL or IP tries to make the server fetch internal resources or execute code.
2. **Cross-tenant access** — one analyst reads or deletes another analyst's scans.
3. **Credential exposure** — passwords, JWTs or enrichment API keys leak.
4. **Privilege escalation** — an analyst gains administrator actions such as the audit log.
5. **Resource exhaustion** — very long inputs, repeated scans or slow enrichment providers.
6. **Misleading verdicts** — the classifier or heuristics mark a benign indicator as malicious, or vice versa.

## Implemented controls

### No active contact with indicators

Sentinel never visits a submitted URL, connects to a submitted IP, scans ports or downloads page content. URL analysis is string-based; IP analysis classifies address properties only. Enrichment is limited to DNS lookups, RDAP queries and VirusTotal API calls against the provider, never against the indicator itself.

### Input handling

- Targets are length-limited and validated by Pydantic schemas.
- URL parsing uses `urllib.parse` and `tldextract`; malformed input is rejected rather than fetched.
- Enrichment calls have short timeouts and failures degrade to a `not_configured` or partial result.
- PDF reports are generated server-side with ReportLab from stored, already-escaped fields.

### Authentication and authorization

- Passwords hashed with bcrypt.
- JWTs signed with `SENTINEL_SECRET_KEY`; token lifetime is configurable.
- The dashboard stores the session JWT in an `HttpOnly`, `SameSite=Lax` cookie. A companion non-`HttpOnly` CSRF cookie is echoed in `X-CSRF-Token` on state-changing requests.
- `Authorization: Bearer <token>` remains supported for API clients and tests; bearer requests are exempt from CSRF checks because browsers never attach that header automatically.
- The first registered account becomes `admin`; later accounts are `analyst`.
- Admin-only endpoints (audit log) check the role on every request.
- Every scan query is scoped to the authenticated `user_id`; users cannot read or delete another user's scans.
- Registration can be disabled with `SENTINEL_REGISTRATION_ENABLED=0`.

### Session and CSRF enforcement

- Registration, login and logout set or clear the session and CSRF cookies.
- The browser talks to the API through a same-origin rewrite/proxy, so the cookie is first-party and `SameSite=Lax` blocks cross-site sends.
- `CsrfMiddleware` rejects state-changing cookie-authenticated requests that omit or mismatch `X-CSRF-Token`, and rejects unsafe requests carrying an unexpected `Origin`.
- Login and registration are exempt from the token check because no authenticated session exists yet.

### Rate limiting

`app/ratelimit.py` limits registration and login per client IP (default 60 requests per 60 seconds, configurable with `RATE_LIMIT_AUTH` and `RATE_LIMIT_WINDOW_SECONDS`). Counters are stored in the shared `rate_limit_counters` table, so every serverless instance pointing at the same database enforces a single budget. If the database is unreachable, the limiter falls back to per-instance counting instead of failing requests.

### Audit logging

Account, scan and administrative actions are written to an `audit_logs` table with the acting user, action, target and timestamp.

### Secrets and exposure

- `.env` files are git-ignored; only `.env.example` is tracked.
- Production values live in the Vercel project environment, not the repository.
- VirusTotal keys are server-side only and never returned to the browser.
- CORS is restricted to the configured dashboard origins.
- API responses include `X-Content-Type-Options`, `X-Frame-Options`, `Referrer-Policy`, `Permissions-Policy`, `Cross-Origin-Opener-Policy` and, over HTTPS, HSTS.

## Residual risks

- **Cookie sessions and CSRF:** the session cookie is httpOnly and SameSite=Lax, and state-changing requests require a matching double-submit token. A cross-site attacker cannot read the CSRF cookie or set the custom header. A compromised same-origin script could still act as the user, and there is no server-side session revocation besides expiry.
- **Rate limiting is best-effort:** registration and login use shared database counters across instances, but a database outage degrades enforcement to per-instance counting and scan endpoints are not limited.
- **Third-party data:** VirusTotal and RDAP results may be incomplete, stale or rate-limited, and their terms apply.
- **Model accuracy:** the Random Forest is trained on a public dataset and favors recall. False positives and false negatives are expected; the score is a triage signal, not a verdict.
- **Single admin role:** there is no granular permission model beyond `admin` and `analyst`.
- **Dependency supply chain:** dependencies are pinned, but no SBOM or provenance verification is published.

## Reporting

This is a personal portfolio project. If you find a vulnerability, open a private security advisory on the GitHub repository rather than a public issue.
