# SecureScan — Enterprise Application Security Assessment Platform

**SecureScan** is a full-stack automated web application vulnerability assessment, authenticated SPA/API discovery, SAST/SCA analysis, standards coverage mapping, remediation retesting, and enterprise reporting platform.

It integrates real security engines (**OWASP ZAP 2.17.1**, **Playwright**, **Semgrep**, **`pip-audit`**, **`npm audit`**, and custom Python HTTP/TLS/CORS/JWT/BOLA analyzers) behind a **Frostline** React + TypeScript interface and a **FastAPI + PostgreSQL + Redis + Celery** backend.

---

## Key Capabilities

- **Authenticated SPA & Browser Discovery (Playwright)**
  - Supports unauthenticated, form-based login, cookie header, Bearer token, custom headers, API login payload, and assisted manual login sessions.
  - Captures `history.pushState` / `replaceState` / `hashchange` / `__NEXT_DATA__` SPA routes, lazy-loaded DOM states, WebSocket endpoints, GraphQL queries, and XHR/fetch traffic while tracking `discovered`, `queued`, `visited`, `crawled`, `tested`, `skipped`, and `failed` pages separately.
- **OWASP ZAP Engine Adapter (`2.17.1`)**
  - Per-scan isolated contexts, replacer authentication injection/cleanup, traditional spidering, conditional AJAX spidering (`ZAP_ENABLE_AJAX_SPIDER`), passive scanning, explicitly authorized active scanning, cancellation/timeout enforcement, and Automation Framework YAML export (`/api/v1/scans/{scan_id}/zap-plan`).
- **Custom DAST & API Security Testing**
  - Passive checks for security headers, cookie attributes, TLS/HTTPS configuration, mixed content, CORS reflection, open redirects, and stack-trace disclosure.
  - OpenAPI/Swagger specification import, GraphQL introspection probing (`__schema`), JWT `alg: none` & `exp` validation, rate-limit header inspection, HTTP `TRACE` checks, and controlled differential two-account BOLA/IDOR testing (`two_account_test_plan` + `secondary_account_headers`).
- **Isolated SAST & SCA Analysis**
  - Processes ZIP source archives and authorized Git repositories in temporary isolated directories (with ZipSlip and zip-bomb checks) without executing untrusted code.
  - Runs **Semgrep** (`1.189.0` with offline ruleset) plus Python AST/secret scanning, **`pip-audit`**, and **`npm audit`**, recording exact tool versions, exit codes, scan durations, files scanned, packages analyzed, and explicit limitations.
- **Vulnerability Intelligence & Standards Coverage**
  - Normalizes and deduplicates findings across engines, separating **Severity** and **Confidence**, mapping findings to **CWE**, **OWASP**, **OWASP WSTG v4.2**, and **OWASP ASVS 5.0**, and computing transparent multi-factor risk scores (`risk_breakdown_json`) without fabricating CVEs or CVSS scores.
  - Evaluates automated requirement coverage across **OWASP ASVS 5.0**, **OWASP WSTG v4.2**, and **OWASP API Security Top 10 (2023)** (`/api/v1/scans/{scan_id}/standards`).
- **Professional Reports & Retesting**
  - Generates **PDF** (ReportLab), **HTML**, **JSON**, and **CSV** reports directly from persisted PostgreSQL assessment records—including scope, authentication coverage, asset/endpoint inventories, standards coverage tables, sanitized evidence, retest history, scanner versions, limitations, and mandatory automated-assessment disclaimers.
  - Supports targeted single-finding retesting (`fixed`, `still_open`, `reopened`) and baseline-vs-current scan comparisons.
- **Enterprise Operations & Security Controls**
  - **RBAC & Multi-Tenancy**: `super_admin`, `org_admin`, `security_engineer`, `developer`, and `auditor` roles with organization isolation, project-level member assignments, and immutable audit trails.
  - **Credential Protection**: Fernet encryption at rest for authentication profiles with credential rotation (`POST /api/v1/projects/{project_id}/auth-profiles/{profile_id}/rotate`) and automatic secret scrubbing across logs, evidence, and reports.
  - **Target Safety & SSRF Defense**: Explicit authorization confirmation, domain/IP allowlisting, redirect destination re-validation, DNS resolution checks, private/loopback/cloud-metadata IP blocking by default, and predefined destructive route exclusions (`/logout`, `/account/delete`, `/payment`, `/admin/reset`).
  - **Governance**: Reusable `ScanPolicy` definitions, `ScheduledScan` definitions & manual triggers, GitHub Actions CI/CD workflow generator, live Multi-Scanner & Worker Health Dashboard, organization data-retention pruning, and optional critical-finding email/webhook notifications.

---

## Architecture

```
SecureScan/
├── backend/
│   ├── app/
│   │   ├── api/v1/              # FastAPI REST & SSE endpoints (auth, dashboard, projects, scans, findings, reports, integrations, enterprise)
│   │   ├── core/                # Pydantic settings & SQLAlchemy PostgreSQL engine
│   │   ├── models/              # Normalized SQLAlchemy models (Org, User, Project, ScanJob, Vulnerability, Standards, Policies, Schedules, Audit)
│   │   ├── schemas/             # Pydantic request/response contracts
│   │   ├── security/            # Argon2id passwords, JWT/refresh sessions, Fernet encryption, redaction, SSRF, scope, RBAC
│   │   ├── scanners/
│   │   │   ├── interfaces/      # Unified ScannerAdapter, ScanContextData, NormalizedFinding schema
│   │   │   ├── browser/         # Playwright authenticated SPA & API crawler
│   │   │   ├── custom_checks/   # Non-destructive HTTP header, cookie, TLS, redirect, mixed content, reflection checks
│   │   │   ├── api_security/    # OpenAPI, GraphQL, JWT, CORS, methods, rate-limit, two-account BOLA analyzer
│   │   │   ├── zap/             # OWASP ZAP REST API & Automation Framework YAML adapter
│   │   │   ├── sast/            # Semgrep + Python AST & secret static analyzer + default offline YAML rules
│   │   │   └── dependency/      # pip-audit & npm audit SCA analyzer
│   │   ├── services/            # Vulnerability normalization, standards coverage, retesting, enterprise ops
│   │   ├── workers/             # Celery scan task orchestration & Redis live SSE progress
│   │   ├── reports/             # ReportLab PDF, HTML, CSV, and JSON report generator
│   │   ├── migrations/          # Alembic PostgreSQL migrations
│   │   └── tests/               # Security controls, ZAP adapter, SAST/SCA/reports, E2E lab & Phase 7 acceptance suites
├── frontend/                    # React 19 + TypeScript + Vite + Tailwind CSS v4 (Frostline UI) + TanStack Query + Zustand + Recharts
├── infrastructure/              # Dockerfiles & Nginx reverse proxy config
├── lab/                         # Controlled intentionally vulnerable local lab app (127.0.0.1 testing only)
├── pilot/                       # Controlled multi-role staging pilot app ("HorizonPay Staging Portal")
├── docs/                        # Architecture gap assessment, pilot onboarding guide, and Phase 7 engineering report
└── docker-compose.yml           # Full stack (PostgreSQL, Redis, OWASP ZAP 2.17.1, Backend, Celery Worker, Frontend)
```

---

## Tech Stack

| Layer | Technologies |
|---|---|
| **Frontend** | React 19, TypeScript, Vite, Tailwind CSS, TanStack Query, Zustand, React Hook Form, Zod, Recharts, Lucide React, Axios |
| **Backend** | Python, FastAPI, Pydantic, SQLAlchemy 2, Alembic, PostgreSQL 16+, Redis 7+, Celery, SSE (`sse-starlette`), ReportLab |
| **Security Engines** | OWASP ZAP (`2.17.1`), Playwright (Chromium), Semgrep (`1.189.0`), `pip-audit`, `npm audit`, Custom HTTP/API Analyzers |

---

## Prerequisites

- **Python** 3.12+
- **Node.js** 20+ and **npm**
- **PostgreSQL** 16+
- **Redis** 7+
- **Chromium / Google Chrome** (for Playwright crawling)
- **OWASP ZAP** (`2.17.1` local daemon on OpenJDK 17+ or Docker `ghcr.io/zaproxy/zaproxy:2.17.1`)
- **Semgrep** (`pip install semgrep` — included in `backend/` runtime usage) & **`pip-audit`**

---

## Local Development Setup

### 1. Environment Configuration

```bash
cp .env.example .env
```

Update `.env` with secure values:
- `DATABASE_URL` & `TEST_DATABASE_URL`: PostgreSQL connection URLs
- `REDIS_URL`, `CELERY_BROKER_URL`, `CELERY_RESULT_BACKEND`: Redis URLs
- `JWT_SECRET_KEY`: Random 64-character hex string
- `SECURESCAN_ENCRYPTION_KEY`: Generated via `python3 -c "from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())"`
- `ALLOW_LOCAL_SCAN_TARGETS`: Keep `false` in production; set `true` only on isolated self-hosted lab/staging workers alongside `LOCAL_SCAN_ALLOWLIST=127.0.0.1,localhost`
- `ZAP_BASE_URL`, `ZAP_API_KEY`, `ZAP_SH_PATH`: OWASP ZAP daemon connection settings

### 2. Database & Backend Installation

```bash
createdb securescan
createdb securescan_test

cd backend
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
pip install semgrep==1.189.0
playwright install chromium

alembic upgrade head
```

### 3. Run Application Services

Terminal 1 — FastAPI API (`http://127.0.0.1:8000`, OpenAPI docs at `/api/docs`):
```bash
cd backend
.venv/bin/uvicorn app.main:app --host 127.0.0.1 --port 8000
```

Terminal 2 — Celery Background Scan Worker:
```bash
cd backend
.venv/bin/celery -A app.workers.scan_tasks.celery_app worker --loglevel=info --concurrency=2
```

Terminal 3 — Vite Frontend (`http://127.0.0.1:5173`):
```bash
cd frontend
npm install
npm run dev
```

Terminal 4 (Optional) — Controlled Local Test Apps (`127.0.0.1` only):
```bash
# Simple vulnerable local lab:
backend/.venv/bin/uvicorn lab.vuln_app:app --host 127.0.0.1 --port 9001

# Multi-role SPA + REST/GraphQL/WebSocket staging pilot (see docs/pilot_guide.md):
backend/.venv/bin/uvicorn pilot.staging_app:app --host 127.0.0.1 --port 9002
```

---

## Docker Compose Deployment

```bash
cp .env.example .env
# Configure strong secrets and ZAP_API_KEY in .env
docker compose up --build -d
docker compose exec backend alembic upgrade head
```

Services defined in [docker-compose.yml](file:///home/developer/Desktop/appscan/docker-compose.yml): `postgres`, `redis`, `zap` (`ghcr.io/zaproxy/zaproxy:2.17.1`), `backend`, `worker`, and `frontend`.

---

## Verification & Automated Tests

```bash
# Backend integration, security, ZAP 2.17.1, Semgrep/SCA, and staging pilot tests:
cd backend
PYTHONPATH=/home/developer/Desktop/appscan/backend:/home/developer/Desktop/appscan \
  .venv/bin/pytest -v app/tests/

# Frontend unit tests & TypeScript production build:
cd frontend
npm test
npm run build
```

---

## Security Limitations & Responsible Use

- **Authorized Targets Only**: Never run SecureScan against third-party systems without explicit written authorization. Target validation enforces SSRF protection and scope constraints by default.
- **No Destructive / Abuse Testing**: Password brute-forcing, DoS checks, destructive state-mutating payloads, and MFA/CAPTCHA bypasses are intentionally excluded.
- **Automated Assessment Scope**: Automated findings and OWASP ASVS / WSTG / API Top 10 coverage mappings do not constitute formal penetration testing clearance or compliance certification; manual assessor validation remains necessary for business logic and contextual authorization checks.
- **Known Operational Notes**: Automated cron scheduling (`ScheduledScan`) exposes CRUD and manual trigger APIs and requires running a `celery beat` scheduler in production for timed polling; live Docker Compose runtime and external SMTP delivery depend on host Docker and SMTP relay configuration. Detailed notes are in [docs/phase7_engineering_report.md](file:///home/developer/Desktop/appscan/docs/phase7_engineering_report.md).
