# SecureScan Staging Application Pilot Onboarding & Assessment Guide

## 1. Authorized Pilot Target Overview

The HorizonPay Staging Portal (`pilot/staging_app.py`) is an authorized multi-role staging target created specifically to validate SecureScan end-to-end capabilities against a realistic architecture:

- **Frontend**: Dynamic client-side SPA using `history.pushState` routes (`/app/overview`, `/app/invoices`, `/app/admin`).
- **Database**: SQLite persistence (`invoices` table with tenant/owner rows).
- **APIs**: REST (`/api/auth/login`, `/api/me`, `/api/invoices`, `/api/invoices/{id}`, `/api/admin/users`), GraphQL (`/graphql`), WebSocket (`/ws/notifications`), and OpenAPI (`/openapi.json`).
- **User Roles**:
  - `alice` (`role=user`, owns Invoice `#1`, `#3`)
  - `bob` (`role=user`, owns Invoice `#2`)
  - `charlie` (`role=admin`)

---

## 2. Target Onboarding Checklist

Before executing any automated assessment, verify every gate below:

1. **Written Authorization**: Confirm the target host/port (`127.0.0.1` self-hosted staging worker only, `ALLOW_LOCAL_SCAN_TARGETS=true`) is explicitly authorized.
2. **Project & Target Registration**:
   - Create a SecureScan project (`Environment: staging`).
   - Add authorized target URL (`http://127.0.0.1:<port>/login`) and confirm explicit authorization.
   - Do not permit public third-party domains in `approved_domains`.
3. **Authentication Profile**:
   - Method: `form` (Username & Password Form) with optional Bearer/Cookie transfer.
   - Login URL: `http://127.0.0.1:<port>/login`
   - Selectors: `#username`, `#password`, `#login-btn`
   - Success indicator: `Signed in as alice`
4. **Two-Account BOLA/IDOR Plan (Optional, Controlled)**:
   - Supply primary account token/headers (`alice`) and secondary account token/headers (`bob`) with an explicit resource plan mapping:
     - `alice_resource_url`: `/api/invoices/1`
     - `bob_resource_url`: `/api/invoices/2`
     - `method`: `GET`
5. **Scope & Safety Controls**:
   - Predefined destructive exclusions active: `*/logout*`, `*/delete*`, `*/payment*`.
   - Rate limit capped conservatively (`<= 10 req/s`).
   - Active scanning only enabled after explicit review confirmation.

---

## 3. End-to-End Pilot Execution Workflow

1. **Validate Target** (`POST /api/v1/scans/validate-target`): Verify DNS/SSRF policy, environment safeguards, and reachability.
2. **Configure & Start Assessment**: Choose `Standard` or `Comprehensive` profile with authenticated crawling, API OpenAPI discovery (`/openapi.json`), and OWASP ZAP passive/active scanning (when ZAP daemon is running).
3. **Verify Authenticated SPA Discovery**:
   - Confirm `auth_verified == true`.
   - Inspect Discovered Pages (`/app/overview`, `/app/invoices`, `/app/admin`, `/login`) and Discovered Endpoints (REST, GraphQL `/graphql`, WebSocket `/ws/notifications`).
   - Review Discovery vs Tested Coverage metrics separately.
4. **Review Security Findings & Standards Mapping**:
   - Inspect **BOLA / Cross-Account Access** (`CWE-639`, `ASVS V8.2.1`, `API1:2023`) backed by differential HTTP evidence between Alice and Bob.
   - Inspect **Missing Clickjacking Header** (`X-Frame-Options`, `WSTG-CLNT-09`) and **GraphQL Introspection Enabled**.
   - Review `GET /api/v1/scans/{scan_id}/standards` for OWASP ASVS 5.0, WSTG 4.2, and API Security Top 10 coverage statuses (`passed`, `failed`, `not_tested`, `needs_manual_review`).
5. **Generate Reports**: Download PDF, HTML, JSON, and CSV reports containing authentication coverage, inventories, evidence, and explicit limitations/disclaimer.
6. **Remediate & Retest**:
   - Apply fix in staging (`POST /pilot/toggle {"enforce_invoice_ownership": true}`).
   - Leave `enable_xfo_header=false` to verify mixed retest accuracy.
   - Execute finding retests (`POST /api/v1/findings/{id}/retest`) and scan comparison (`GET /api/v1/scans/compare`) to confirm Fixed vs Still Open state transitions.
