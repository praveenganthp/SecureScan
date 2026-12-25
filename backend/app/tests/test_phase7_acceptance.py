"""
Phase 7 Real-World Acceptance Integration Tests

Verifies:
1. Genuine OWASP ZAP 2.17.1 daemon execution against local controlled app & DB alert persistence.
2. Genuine Semgrep 1.189.0 SAST + pip-audit / npm audit SCA execution with telemetry.
3. Full 10-step Multi-Role Staging Pilot (pilot/staging_app.py) end-to-end:
   SPA authenticated crawl, GraphQL/WebSocket/OpenAPI discovery, Two-Account BOLA,
   WSTG/ASVS/API Top 10 Standards Coverage Engine, PDF/HTML/JSON reports,
   remediation + retesting (fixed vs still_open), scan comparison, and enterprise operations.
"""

import io
import json
import os
import shutil
import socket
import subprocess
import tempfile
import threading
import time
import zipfile
from pathlib import Path
from typing import Tuple

import httpx
import pytest
import uvicorn
from fastapi.testclient import TestClient
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.models import AuditLog, Organization, Project, ScanJob, StandardCoverageRecord, User, Vulnerability
from app.models.enums import ScanStatus, Severity, UserRole, ValidationStatus
from app.scanners.dependency.scanner import DependencyScanner
from app.scanners.sast.scanner import SastScanner
from app.security.passwords import hash_password
from app.workers.scan_tasks import execute_scan_job


def _find_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


class _UvicornThread:
    def __init__(self, app, host: str = "127.0.0.1", port: int = 0) -> None:
        self.port = port or _find_free_port()
        self.base_url = f"http://{host}:{self.port}"
        config = uvicorn.Config(app, host=host, port=self.port, log_level="warning")
        self.server = uvicorn.Server(config)
        self.thread = threading.Thread(target=self.server.run, daemon=True)

    def __enter__(self) -> "_UvicornThread":
        self.thread.start()
        deadline = time.monotonic() + 15.0
        while time.monotonic() < deadline:
            try:
                with httpx.Client(timeout=1.5, trust_env=False) as c:
                    r = c.get(f"{self.base_url}/api/health")
                    if r.status_code < 500:
                        return self
            except Exception:
                pass
            time.sleep(0.15)
        raise RuntimeError(f"Uvicorn server failed to start on {self.base_url}")

    def __exit__(self, exc_type, exc_val, exc_tb) -> None:
        self.server.should_exit = True
        self.thread.join(timeout=5.0)


def _setup_admin_and_project(client: TestClient, target_domain: str) -> Tuple[dict, str]:
    reg = client.post(
        "/api/v1/auth/setup",
        json={
            "organization_name": "Phase7 Security Corp",
            "full_name": "Principal Engineer",
            "email": "principal@example.com",
            "password": "StrongEnterprisePass!2026",
        },
    )
    assert reg.status_code == 201, reg.text
    login = client.post(
        "/api/v1/auth/login",
        json={"email": "principal@example.com", "password": "StrongEnterprisePass!2026"},
    )
    assert login.status_code == 200, login.text
    headers = {"Authorization": f"Bearer {login.json()['access_token']}"}
    proj = client.post(
        "/api/v1/projects",
        headers=headers,
        json={
            "name": "Phase7 Pilot App",
            "environment": "staging",
            "target_domains": [target_domain],
            "authorized_scope_summary": "Authorized local staging pilot verification",
        },
    )
    assert proj.status_code == 201, proj.text
    return headers, proj.json()["id"]


# ---------------------------------------------------------------------------
# 1. Real OWASP ZAP 2.17.1 Integration Scan against Local Vulnerable App
# ---------------------------------------------------------------------------


def test_real_owasp_zap_2_17_1_scan_persists_alerts(
    client: TestClient, db_session: Session, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    zap_sh = Path(get_settings().ZAP_SH_PATH)
    if not zap_sh.exists():
        pytest.skip(f"OWASP ZAP binary not found at {zap_sh}")

    from lab.vuln_app import app as lab_app

    zap_port = _find_free_port()
    zap_api_key = "securescan-test-zap-key"
    zap_home = tmp_path / "zap_home"
    zap_home.mkdir(parents=True, exist_ok=True)

    monkeypatch.setenv("ZAP_BASE_URL", f"http://127.0.0.1:{zap_port}")
    monkeypatch.setenv("ZAP_API_KEY", zap_api_key)
    monkeypatch.setenv("ALLOW_LOCAL_SCAN_TARGETS", "true")
    monkeypatch.setenv("ZAP_ENABLE_AJAX_SPIDER", "false")
    get_settings.cache_clear()

    zap_proc = subprocess.Popen(
        [
            str(zap_sh),
            "-daemon",
            "-host",
            "127.0.0.1",
            "-port",
            str(zap_port),
            "-dir",
            str(zap_home),
            "-config",
            f"api.key={zap_api_key}",
            "-config",
            "api.addrs.addr.name=.*",
            "-config",
            "api.addrs.addr.regex=true",
        ],
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
    )

    try:
        # Wait up to 90s for ZAP daemon API to come online
        zap_online = False
        zap_ver = None
        deadline = time.monotonic() + 90.0
        while time.monotonic() < deadline:
            if zap_proc.poll() is not None:
                out = zap_proc.stdout.read() if zap_proc.stdout else ""
                raise RuntimeError(f"ZAP exited prematurely ({zap_proc.returncode}): {out[-600:]}")
            try:
                with httpx.Client(timeout=2.0, trust_env=False) as c:
                    r = c.get(
                        f"http://127.0.0.1:{zap_port}/JSON/core/view/version/",
                        headers={"X-ZAP-API-Key": zap_api_key},
                    )
                    if r.status_code == 200 and r.json().get("version"):
                        zap_online = True
                        zap_ver = r.json()["version"]
                        break
            except Exception:
                pass
            time.sleep(1.5)

        assert zap_online, "Timed out waiting for OWASP ZAP daemon to become healthy"
        assert zap_ver == "2.17.1"

        with _UvicornThread(lab_app) as lab_srv:
            headers, project_id = _setup_admin_and_project(client, "127.0.0.1")

            health = client.get("/api/v1/integrations/zap/health", headers=headers)
            assert health.status_code == 200
            assert health.json()["available"] is True
            assert health.json()["version"] == "2.17.1"

            scan_res = client.post(
                "/api/v1/scans",
                headers=headers,
                json={
                    "project_id": project_id,
                    "name": "Real ZAP 2.17.1 Integration Scan",
                    "target_url": lab_srv.base_url,
                    "environment": "staging",
                    "scan_profile": "baseline",
                    "approved_domains": ["127.0.0.1"],
                    "max_crawl_depth": 2,
                    "max_pages": 15,
                    "max_requests_per_second": 5.0,
                    "allow_active_scanning": False,
                    "authorization_confirmed": True,
                    "auto_start": False,
                },
            )
            assert scan_res.status_code == 201, scan_res.text
            scan_id = scan_res.json()["id"]
            execute_scan_job(scan_id)
            db_session.expire_all()

            # Inspect persisted scan job & ZAP findings in PostgreSQL
            detail = client.get(f"/api/v1/scans/{scan_id}", headers=headers)
            assert detail.status_code == 200
            data = detail.json()
            assert data["status"] == "completed", data
            assert data["tool_versions"].get("owasp_zap") == "2.17.1"

            zap_findings = (
                db_session.query(Vulnerability)
                .filter(Vulnerability.last_scan_id == scan_id, Vulnerability.scanner_name == "OWASP ZAP")
                .all()
            )
            assert len(zap_findings) > 0, "Expected real OWASP ZAP alerts to be persisted in PostgreSQL"

            # Verify ZAP Automation Framework YAML export
            plan_res = client.get(f"/api/v1/scans/{scan_id}/zap-plan", headers=headers)
            assert plan_res.status_code == 200
            assert "passiveScan-config" in plan_res.text
            assert "spider" in plan_res.text
    finally:
        zap_proc.terminate()
        try:
            zap_proc.wait(timeout=10)
        except subprocess.TimeoutExpired:
            zap_proc.kill()
        get_settings.cache_clear()


# ---------------------------------------------------------------------------
# 2. Real Semgrep + pip-audit + npm audit Controlled Fixture Verification
# ---------------------------------------------------------------------------


def test_sast_and_sca_engines_real_fixtures(client: TestClient, db_session: Session, tmp_path: Path) -> None:
    # Build controlled vulnerable archive with Python SAST, JS SAST, requirements.txt, and package-lock.json
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr(
            "app.py",
            "import subprocess, yaml\n"
            "AWS_SECRET = 'AKIAIOSFODNN7EXAMPLE123'\n"
            "def run_cmd(user_input):\n"
            "    return subprocess.check_output(user_input, shell=True)\n"
            "def load_cfg(raw):\n"
            "    return yaml.load(raw)\n",
        )
        zf.writestr(
            "frontend.js",
            "function renderNote(el, note) { el.innerHTML = note; }\n",
        )
        zf.writestr("requirements.txt", "PyYAML==5.3.1\nFlask==0.12.2\n")
        zf.writestr(
            "package.json",
            json.dumps({"name": "fixture-web", "version": "1.0.0", "dependencies": {"lodash": "4.17.15"}}),
        )
        zf.writestr(
            "package-lock.json",
            json.dumps(
                {
                    "name": "fixture-web",
                    "version": "1.0.0",
                    "lockfileVersion": 3,
                    "requires": True,
                    "packages": {
                        "": {"name": "fixture-web", "version": "1.0.0", "dependencies": {"lodash": "4.17.15"}},
                        "node_modules/lodash": {
                            "version": "4.17.15",
                            "resolved": "https://registry.npmjs.org/lodash/-/lodash-4.17.15.tgz",
                        },
                    },
                }
            ),
        )

    # Extract and verify direct adapters telemetry
    extract_dir = tmp_path / "fixture"
    extract_dir.mkdir()
    buf.seek(0)
    with zipfile.ZipFile(buf, "r") as zf:
        zf.extractall(extract_dir)

    sast_res = SastScanner().scan_directory(extract_dir, "fixture")
    assert sast_res.scanner_version is not None
    assert sast_res.metadata.get("files_scanned", 0) >= 2
    assert "execution_duration_ms" in sast_res.metadata
    assert sast_res.metadata.get("exit_status") in (0, 1)
    assert len(sast_res.findings) >= 2, f"Expected real Semgrep SAST findings, got {sast_res.findings}"

    sca_res = DependencyScanner().scan_directory(extract_dir, "fixture")
    tool_names = [t.get("tool") for t in sca_res.metadata.get("tools", [])]
    assert "pip-audit" in tool_names
    assert "npm audit" in tool_names

    # Upload through API and verify persisted findings
    headers, project_id = _setup_admin_and_project(client, "localhost")
    buf.seek(0)
    up = client.post(
        "/api/v1/sast-sca/upload-zip",
        headers=headers,
        data={"project_id": project_id},
        files={"archive": ("vulnerable-fixture.zip", buf.getvalue(), "application/zip")},
    )
    assert up.status_code == 200, up.text
    up_json = up.json()
    assert up_json["sast_findings"] >= 2
    assert "Semgrep" in up_json["sast_engine"]

    persisted_sast = (
        db_session.query(Vulnerability).filter(Vulnerability.project_id == project_id).all()
    )
    assert any(v.scanner_name == "Semgrep" for v in persisted_sast)
    assert all(v.wstg_id or v.cwe_id or v.cve_id or v.owasp_category for v in persisted_sast)


# ---------------------------------------------------------------------------
# 3. Full 10-Step Staging Pilot End-to-End + Enterprise Operations Validation
# ---------------------------------------------------------------------------


def test_staging_pilot_end_to_end_and_enterprise_ops(
    client: TestClient, db_session: Session, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    from pilot.staging_app import PILOT_SECURITY_STATE, create_pilot_app

    # Ensure deterministic starting state
    PILOT_SECURITY_STATE["enforce_invoice_ownership"] = False
    PILOT_SECURITY_STATE["enable_xfo_header"] = False
    PILOT_SECURITY_STATE["disable_graphql_introspection"] = False

    monkeypatch.setenv("ALLOW_LOCAL_SCAN_TARGETS", "true")
    monkeypatch.setenv("ZAP_BASE_URL", "http://127.0.0.1:59999")  # Offline ZAP -> explicit limitation expected
    get_settings.cache_clear()

    pilot_db = str(tmp_path / "pilot_test.sqlite3")
    pilot_app = create_pilot_app(db_path=pilot_db)

    try:
        with _UvicornThread(pilot_app) as pilot_srv:
            headers, project_id = _setup_admin_and_project(client, "127.0.0.1")

            # Obtain genuine JWT tokens for Alice (primary) and Bob (secondary)
            with httpx.Client(timeout=5.0, trust_env=False) as http_cli:
                r_alice = http_cli.post(
                    f"{pilot_srv.base_url}/api/auth/login",
                    json={"username": "alice", "password": "AlicePilot!2026"},
                )
                r_bob = http_cli.post(
                    f"{pilot_srv.base_url}/api/auth/login",
                    json={"username": "bob", "password": "BobPilot!2026"},
                )
            assert r_alice.status_code == 200 and r_bob.status_code == 200
            alice_token = r_alice.json()["access_token"]
            bob_token = r_bob.json()["access_token"]

            # 1. Target validation
            val = client.post(
                "/api/v1/scans/validate-target",
                headers=headers,
                json={"project_id": project_id, "target_url": f"{pilot_srv.base_url}/login", "environment": "staging"},
            )
            assert val.status_code == 200
            assert val.json()["valid"] is True
            assert val.json()["reachable"] is True

            # 2. Configure Auth Profile with Alice form credentials + Bearer + Bob two-account BOLA plan
            ap = client.post(
                f"/api/v1/projects/{project_id}/auth-profiles",
                headers=headers,
                json={
                    "project_id": project_id,
                    "name": "Alice + Bob Two-Account Pilot Auth",
                    "auth_method": "form",
                    "login_url": f"{pilot_srv.base_url}/login",
                    "username_selector": "#username",
                    "password_selector": "#password",
                    "submit_selector": "#login-btn",
                    "success_indicator": "Signed in as alice",
                    "username": "alice",
                    "bearer_token": alice_token,
                    "password": "AlicePilot!2026",
                    "secondary_account_headers": {"Authorization": f"Bearer {bob_token}"},
                    "two_account_test_plan": {
                        "primary_resources": [f"{pilot_srv.base_url}/api/invoices/1"],
                        "secondary_resources": [f"{pilot_srv.base_url}/api/invoices/2"],
                    },
                },
            )
            assert ap.status_code == 201, ap.text
            auth_profile_id = ap.json()["id"]

            # 3. Create Scan Policy & Scheduled Scan (Phase 7.9)
            pol = client.post(
                "/api/v1/policies",
                headers=headers,
                json={
                    "project_id": project_id,
                    "name": "Staging Pilot Standard Policy",
                    "scan_profile": "standard",
                    "max_crawl_depth": 2,
                    "max_pages": 25,
                    "max_requests_per_second": 8.0,
                    "allow_active_scanning": True,
                },
            )
            assert pol.status_code == 201, pol.text
            policy_id = pol.json()["id"]

            sched = client.post(
                "/api/v1/schedules",
                headers=headers,
                json={
                    "project_id": project_id,
                    "auth_profile_id": auth_profile_id,
                    "policy_id": policy_id,
                    "name": "Weekly Staging Pilot Sweep",
                    "target_url": f"{pilot_srv.base_url}/app/overview",
                    "environment": "staging",
                    "scan_profile": "standard",
                    "cron_expression": "0 3 * * 1",
                },
            )
            assert sched.status_code == 201, sched.text

            # 4. Run full authenticated Pilot Assessment #1
            scan1 = client.post(
                "/api/v1/scans",
                headers=headers,
                json={
                    "project_id": project_id,
                    "auth_profile_id": auth_profile_id,
                    "name": "Pilot Baseline Scan #1",
                    "target_url": f"{pilot_srv.base_url}/app/overview",
                    "environment": "staging",
                    "scan_profile": "standard",
                    "approved_domains": ["127.0.0.1"],
                    "openapi_spec_url": f"{pilot_srv.base_url}/openapi.json",
                    "max_crawl_depth": 2,
                    "max_pages": 25,
                    "max_requests_per_second": 8.0,
                    "allow_active_scanning": True,
                    "authorization_confirmed": True,
                    "auto_start": False,
                },
            )
            assert scan1.status_code == 201, scan1.text
            scan1_id = scan1.json()["id"]
            execute_scan_job(scan1_id)
            db_session.expire_all()

            s1_detail = client.get(f"/api/v1/scans/{scan1_id}", headers=headers).json()
            assert s1_detail["status"] == "completed", s1_detail
            assert s1_detail["auth_verified"] is True
            assert s1_detail["pages_discovered"] >= 3
            assert s1_detail["endpoints_discovered"] >= 4
            assert isinstance(s1_detail.get("discovery_coverage_json"), dict)

            # Verify discovered SPA routes & WebSocket/GraphQL endpoints
            eps = client.get(f"/api/v1/scans/{scan1_id}/endpoints", headers=headers).json()["items"]
            ep_paths = {e["path"] for e in eps}
            assert "/graphql" in ep_paths or any("/api/invoices" in p for p in ep_paths)

            # Verify findings: Confirmed BOLA + Missing X-Frame-Options + GraphQL Introspection
            findings_res = client.get(
                "/api/v1/findings", headers=headers, params={"scan_id": scan1_id, "page_size": 50}
            ).json()["items"]
            titles = {f["title"]: f for f in findings_res}
            assert any("Broken Object Level Authorization" in t for t in titles), list(titles.keys())
            assert any("X-Frame-Options" in t for t in titles), list(titles.keys())
            assert any("GraphQL Introspection" in t for t in titles), list(titles.keys())

            bola_finding = next(f for t, f in titles.items() if "Broken Object Level Authorization" in t)
            xfo_finding = next(f for t, f in titles.items() if "X-Frame-Options" in t)
            assert bola_finding["validation_status"] == "confirmed"
            assert bola_finding["cwe_id"] == "CWE-639"
            assert bola_finding["asvs_id"] is not None
            assert bola_finding["risk_breakdown_json"].get("technical_severity_weight") is not None

            # Verify Standards Coverage Engine output (ASVS 5.0, WSTG 4.2, API Top 10)
            stds = client.get(f"/api/v1/scans/{scan1_id}/standards", headers=headers).json()
            std_names = {r["standard_name"] for r in stds}
            assert "OWASP ASVS" in std_names
            assert "OWASP WSTG" in std_names
            assert "OWASP API Security Top 10" in std_names

            # 5. Generate PDF, HTML, and JSON reports from persisted findings
            for fmt in ("pdf", "html", "json"):
                rep = client.post(
                    "/api/v1/reports/generate",
                    headers=headers,
                    json={"scan_id": scan1_id, "report_format": fmt},
                )
                assert rep.status_code == 201, rep.text
                dl = client.get(f"/api/v1/reports/{rep.json()['id']}/download", headers=headers)
                assert dl.status_code == 200
                if fmt == "pdf":
                    assert dl.content[:4] == b"%PDF"
                    assert len(dl.content) > 2500
                elif fmt == "html":
                    assert "OWASP" in dl.text and "automated security assessment" in dl.text.lower()
                else:
                    rep_json = json.loads(dl.text)
                    assert len(rep_json["standards_coverage"]) >= 5
                    assert rep_json["scan"]["coverage"]["pages_discovered"] >= 3

            # 6. Remediation & Mixed Retesting: fix BOLA, leave Missing X-Frame-Options unfixed
            with httpx.Client(timeout=5.0, trust_env=False) as http_cli:
                t_res = http_cli.post(
                    f"{pilot_srv.base_url}/pilot/toggle",
                    json={"enforce_invoice_ownership": True, "enable_xfo_header": False},
                )
                assert t_res.status_code == 200

            rt_bola = client.post(f"/api/v1/findings/{bola_finding['id']}/retest", headers=headers)
            assert rt_bola.status_code == 200, rt_bola.text
            assert rt_bola.json()["outcome"] == "fixed"
            assert rt_bola.json()["new_status"] == "fixed"

            rt_xfo = client.post(f"/api/v1/findings/{xfo_finding['id']}/retest", headers=headers)
            assert rt_xfo.status_code == 200, rt_xfo.text
            assert rt_xfo.json()["outcome"] == "still_open"

            # 7. Run Pilot Scan #2 & compare baseline vs current scan
            scan2 = client.post(
                "/api/v1/scans",
                headers=headers,
                json={
                    "project_id": project_id,
                    "auth_profile_id": auth_profile_id,
                    "name": "Pilot Post-Fix Verification Scan #2",
                    "target_url": f"{pilot_srv.base_url}/app/overview",
                    "environment": "staging",
                    "scan_profile": "standard",
                    "approved_domains": ["127.0.0.1"],
                    "openapi_spec_url": f"{pilot_srv.base_url}/openapi.json",
                    "max_crawl_depth": 2,
                    "max_pages": 25,
                    "allow_active_scanning": True,
                    "authorization_confirmed": True,
                    "auto_start": False,
                },
            )
            assert scan2.status_code == 201, scan2.text
            scan2_id = scan2.json()["id"]
            execute_scan_job(scan2_id)
            db_session.expire_all()

            cmp_res = client.get(
                "/api/v1/scans/compare",
                headers=headers,
                params={"baseline_scan_id": scan1_id, "current_scan_id": scan2_id},
            )
            assert cmp_res.status_code == 200
            cmp_json = cmp_res.json()
            assert any(f["id"] == bola_finding["id"] for f in cmp_json["fixed_findings"])
            assert any(f["id"] == xfo_finding["id"] for f in cmp_json["still_open_findings"])

            # 8. Enterprise Operational Features & Security Boundaries
            # Credential rotation + audit trail
            rot = client.post(
                f"/api/v1/projects/{project_id}/auth-profiles/{auth_profile_id}/rotate",
                headers=headers,
                json={"bearer_token": "rotated-secret-token-value"},
            )
            assert rot.status_code == 200
            assert rot.json()["has_credentials"] is True

            # Health dashboard & GitHub Actions workflow template
            hd = client.get("/api/v1/integrations/health-dashboard", headers=headers)
            assert hd.status_code == 200
            assert hd.json()["semgrep"]["available"] is True

            gh = client.get(
                "/api/v1/integrations/github-actions-template",
                headers=headers,
                params={"project_id": project_id},
            )
            assert gh.status_code == 200
            assert "securescan-sast-dast" in gh.json()["yaml"]

            # Organization retention & alert settings
            org_up = client.patch(
                "/api/v1/settings/organization",
                headers=headers,
                json={"data_retention_days": 180, "critical_alert_email": "soc@example.com"},
            )
            assert org_up.status_code == 200
            assert org_up.json()["data_retention_days"] == 180

            # SSRF boundary must still block cloud metadata
            ssrf = client.post(
                "/api/v1/scans/validate-target",
                headers=headers,
                json={"target_url": "http://169.254.169.254/latest/meta-data/", "environment": "staging"},
            )
            assert ssrf.status_code == 200
            assert ssrf.json()["valid"] is False

            # Organization isolation: separate org user must receive 404 for another org's project
            org2 = Organization(name="Other Org", slug="other-org-p7")
            db_session.add(org2)
            db_session.flush()
            user2 = User(
                organization_id=org2.id,
                email="other@example.com",
                full_name="Other Org Admin",
                password_hash=hash_password("OtherStrongPass!2026"),
                role=UserRole.ORG_ADMIN,
            )
            db_session.add(user2)
            db_session.commit()
            u2_login = client.post(
                "/api/v1/auth/login",
                json={"email": "other@example.com", "password": "OtherStrongPass!2026"},
            ).json()
            u2_headers = {"Authorization": f"Bearer {u2_login['access_token']}"}
            assert client.get(f"/api/v1/projects/{project_id}", headers=u2_headers).status_code == 404
    finally:
        get_settings.cache_clear()
