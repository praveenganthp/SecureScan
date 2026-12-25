# SecureScan — Phase 7 Feature-Gap Assessment

**Assessment Date**: 2026-12-12  
**Scope**: Full inspection of `backend/`, `frontend/`, `infrastructure/`, `lab/`, and `docker-compose.yml`.

---

## 1. Fully Implemented Functionality
- **Authentication & RBAC**: Argon2 password hashing (`app/security/passwords.py`), JWT + rotating SHA-256 refresh tokens (`app/security/tokens.py`), 5-role RBAC (`super_admin`, `org_admin`, `security_engineer`, `developer`, `auditor`), and multi-tenant organization isolation (`app/security/rbac.py`).
- **SSRF, Scope & Secret Protection**: DNS resolution + private/loopback/metadata blocking + DNS rebinding check + redirect validation (`app/security/ssrf.py`), URL normalization & destructive route exclusions (`app/security/scope.py`), Fernet encryption at rest (`app/security/encryption.py`), and HTTP/log secret redaction (`app/security/redaction.py`).
- **PostgreSQL & Alembic Schema**: Normalized models for organizations, users, projects, targets, auth profiles, scan configs/jobs/stages/logs, discovered pages/endpoints/assets, vulnerabilities, evidence, comments, retests, reports, integrations, and audit logs.
- **Enterprise Frostline Frontend**: Complete React + TypeScript + Vite UI with Frostline Light & Midnight Dark themes, `FrostedComposer` target URL input, 5-step scan wizard, live SSE scan console, vulnerability management & triage, inline report preview, remediation lanes, and scan comparison.
- **Custom HTTP/TLS Checks & ReportLab PDF/HTML/CSV/JSON Export**: Security headers, cookies, TLS protocol/certificate verification, mixed content, sensitive files, open redirect, and sanitized multi-format reporting.

## 2. Implemented but Not End-to-End Verified Against Real External Engines
- **OWASP ZAP Adapter (`app/scanners/zap/adapter.py`)**: Uses real ZAP REST API endpoints (`/JSON/core/view/version/`, `/JSON/context/...`, `/JSON/spider/...`, `/JSON/pscan/...`, `/JSON/ascan/...`, `/JSON/core/view/alerts/`), verified previously only against a local HTTP mock (`test_zap_adapter.py`) because ZAP was not installed on the host.
- **Semgrep SAST (`app/scanners/sast/scanner.py`)**: `semgrep` binary was not installed in `.venv`, so SAST tests exercised only the built-in Python AST + secret fallback.
- **SCA (`app/scanners/dependency/scanner.py`)**: `pip-audit` and `npm` exist, but hadn't been run against dedicated controlled vulnerable `requirements.txt` / `package-lock.json` fixtures with full telemetry recording.

## 3. Partially Implemented Functionality
- **OWASP ZAP Integration**:
  - `docker-compose.yml` uses floating `ghcr.io/zaproxy/zaproxy:stable` instead of a pinned version.
  - Missing ZAP Automation Framework YAML plan support and AJAX Spider (`ajaxSpider/action/scan`) integration for JS-heavy SPAs.
- **SAST / SCA Telemetry**:
  - `SastScanner` and `DependencyScanner` did not track/return structured `exit_status`, `execution_duration_ms`, `files_scanned`, `packages_analyzed`, or `scan_errors`.
- **Playwright Crawler (`app/scanners/browser/crawler.py`)**:
  - Lacks SPA client-side route interception (`pushState`/`popstate`/lazy-scroll interaction), WebSocket endpoint capture, GraphQL request detection, session expiration detection/JWT refresh handling, and separate `queued`/`visited` tracking in a structured discovery coverage summary.
- **API Security (`app/scanners/api_security/scanner.py`)**:
  - Lacks GraphQL schema/introspection discovery, JWT header/claim configuration checks (`alg: none`, missing `exp`), rate-limit behavior probing, sensitive PII/token exposure checks, and bidirectional primary-vs-secondary resource ownership testing (`Account A resource` vs `Account B resource`).
- **Vulnerability Intelligence & Reporting**:
  - Missing WSTG test IDs (`WSTG-*`), OWASP ASVS 5.0 requirement IDs, and exposure/exploitability/business-context factors in risk scoring.
  - Reports do not yet include a dedicated **Standards Coverage Mapping** section, **Authentication Coverage** summary, **Discovered Asset Inventory**, **API Endpoint Inventory**, or **Retest History**.

## 4. Missing Functionality
- **Security Standards Coverage Engine (Phase 7.6)**: No database model, evaluation engine, or API/UI for mapping tests to **OWASP ASVS 5.0**, **OWASP WSTG 4.2**, and **OWASP API Security Top 10 (2023)** with per-requirement status (`passed`, `failed`, `not_tested`, `not_applicable`, `needs_manual_review`).
- **Realistic Multi-Role Staging Pilot App (Phase 7.8)**: Existing `lab/vuln_app.py` is single-role HTML/JSON without a database, multi-role access control, dynamic SPA router, GraphQL, or WebSocket endpoints.
- **Enterprise Operational Features (Phase 7.9)**:
  - Scheduled recurring scans.
  - Reusable scan policy templates.
  - Project-level member ACL management endpoints/UI.
  - GitHub Actions CI/CD workflow integration generator.
  - Critical finding notification rules (SMTP/webhook).
  - Data retention policy & cleanup job.
  - Auth profile credential rotation & encryption key rotation support.
  - Live background worker & multi-scanner health dashboard.

## 5. Security Risks Identified
1. **Unpinned Container Tag**: `zaproxy:stable` in `docker-compose.yml` introduces non-reproducible scanner behavior across builds.
2. **Default Empty `ZAP_API_KEY` in Local `.env`**: Allows unauthenticated local access to ZAP API if bound beyond loopback.
3. **Crawler Session Staleness**: Long authenticated crawls do not re-check `logged_out_indicator` mid-crawl to detect expired sessions or trigger JWT refresh, risking silent unauthenticated 401/login-redirect coverage gaps.
4. **Incomplete BOLA Evidence**: Two-account authz testing currently checks only Account B accessing an Account A URL without tracking explicit Account A vs. Account B resource matrices.

## 6. Recommended Implementation Order
1. **Phase 7.1 & 7.2 (Immediate)**: Install pinned **OWASP ZAP v2.17.1** and **Semgrep 1.189.0**, upgrade ZAP adapter (Automation Framework + AJAX spider + pinned Docker image), add full SAST/SCA execution telemetry, and verify both with real integration tests.
2. **Phase 7.3 & 7.4 (Core Engine Depth)**: Upgrade Playwright SPA/WebSocket/GraphQL/session-refresh crawling and API JWT/GraphQL/rate-limit/two-account authorization testing.
3. **Phase 7.5, 7.6 & 7.7 (Intelligence, Standards & Reports)**: Add WSTG/ASVS/API Top 10 mappings, Standards Coverage database persistence & API, enhanced transparent risk scoring, and upgraded PDF/HTML/JSON reports.
4. **Phase 7.8 & 7.9 (Pilot & Enterprise Ops)**: Build & run the multi-role staging pilot app, add scheduled scans, scan policies, project ACLs, retention, credential rotation, critical alerts, GitHub Actions template, and scanner/worker health dashboard.
5. **Phase 7.10 (Acceptance)**: Run full backend + frontend + real ZAP/Semgrep/SCA/Pilot acceptance suite and publish the final engineering report.
