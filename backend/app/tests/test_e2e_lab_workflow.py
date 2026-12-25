import socket
import threading
import time

import httpx
import uvicorn
from fastapi.testclient import TestClient

from lab.vuln_app import LAB_STATE, app as lab_app


def _find_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def test_full_end_to_end_authenticated_scan_report_retest_and_compare(client: TestClient, monkeypatch):
    # Reset lab toggles to vulnerable state
    LAB_STATE.update({"fix_headers": False, "fix_cors": False, "fix_xss": False, "fix_auth_api": False})

    # Ensure background tasks run inline via BackgroundTasks (no external Celery worker needed in pytest)
    import app.api.v1.scans as scans_api_mod

    monkeypatch.setattr(scans_api_mod, "_dispatch_scan", lambda db, scan, bg: bg.add_task(scans_api_mod.execute_scan_job, str(scan.id)))

    port = _find_free_port()
    config = uvicorn.Config(lab_app, host="127.0.0.1", port=port, log_level="error")
    server = uvicorn.Server(config)
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()

    base_url = f"http://127.0.0.1:{port}"
    for _ in range(30):
        try:
            r = httpx.get(base_url, timeout=1.0, trust_env=False)
            if r.status_code == 200:
                break
        except Exception:
            time.sleep(0.15)

    try:
        # 1. Bootstrap & Login
        setup_res = client.post(
            "/api/v1/auth/setup",
            json={
                "organization_name": "Enterprise Security",
                "full_name": "Principal Engineer",
                "email": "lead@example.com",
                "password": "EnterprisePass!2026",
            },
        )
        assert setup_res.status_code == 201
        tok = client.post(
            "/api/v1/auth/login",
            json={"email": "lead@example.com", "password": "EnterprisePass!2026"},
        ).json()["access_token"]
        hdr = {"Authorization": f"Bearer {tok}"}

        # 2. Create Project
        proj = client.post(
            "/api/v1/projects",
            headers=hdr,
            json={
                "name": "Local Lab Portal",
                "environment": "staging",
                "target_domains": ["127.0.0.1"],
                "authorized_scope_summary": "Full authorized lab testing",
            },
        ).json()
        project_id = proj["id"]

        # 3. Pre-validate target
        val = client.post(
            "/api/v1/scans/validate-target",
            headers=hdr,
            json={"project_id": project_id, "target_url": base_url, "environment": "staging"},
        )
        assert val.status_code == 200
        assert val.json()["valid"] is True
        assert val.json()["reachable"] is True

        # 4. Create and run authenticated Playwright + Custom + API scan
        scan_res = client.post(
            "/api/v1/scans",
            headers=hdr,
            json={
                "project_id": project_id,
                "name": "Initial Authenticated Lab Scan",
                "target_url": base_url,
                "environment": "staging",
                "scan_profile": "standard",
                "approved_domains": ["127.0.0.1"],
                "exclude_patterns": ["*/logout*"],
                "max_crawl_depth": 3,
                "max_pages": 25,
                "max_requests_per_second": 20.0,
                "allow_active_scanning": True,
                "authorization_confirmed": True,
                "inline_auth": {
                    "auth_method": "form",
                    "login_url": f"{base_url}/login",
                    "username": "labuser",
                    "password": "labpass123",
                    "username_selector": 'input[name="username"]',
                    "password_selector": 'input[name="password"]',
                    "submit_selector": 'button[type="submit"]',
                    "success_indicator": "Welcome Lab User",
                    "logged_out_indicator": "Please sign in",
                },
                "auto_start": True,
            },
        )
        assert scan_res.status_code == 201
        scan_id = scan_res.json()["id"]

        # Wait for background task completion
        scan_data = client.get(f"/api/v1/scans/{scan_id}", headers=hdr).json()
        assert scan_data["status"] == "completed", f"Scan failed: {scan_data.get('error_message')}"
        assert scan_data["auth_verified"] is True
        assert scan_data["pages_crawled"] >= 3

        # 5. Verify authenticated pages & API endpoints discovered (and /logout skipped)
        pages = client.get(f"/api/v1/scans/{scan_id}/pages", headers=hdr).json()["items"]
        crawled_urls = {p["normalized_url"] for p in pages if p["crawl_status"] == "crawled"}
        skipped_urls = {p["normalized_url"] for p in pages if p["crawl_status"] == "skipped"}
        assert any("/dashboard" in u for u in crawled_urls)
        assert any("/admin/reports" in u for u in crawled_urls)
        assert any("/logout" in u for u in skipped_urls)

        endpoints = client.get(f"/api/v1/scans/{scan_id}/endpoints", headers=hdr).json()["items"]
        assert any(ep["path"] == "/api/items" for ep in endpoints)

        # 6. Verify real findings persisted & secrets NOT exposed in logs or evidence
        findings = client.get("/api/v1/findings", headers=hdr, params={"project_id": project_id}).json()["items"]
        titles = [f["title"] for f in findings]
        assert any("Content-Security-Policy" in t for t in titles)
        assert any("CORS" in t for t in titles)
        assert any("Open Redirect" in t for t in titles)
        assert any("Reflection" in t for t in titles)

        prog = client.get(f"/api/v1/scans/{scan_id}/progress", headers=hdr).json()
        all_logs = "\n".join(l["message"] for l in prog["recent_logs"])
        assert "labpass123" not in all_logs

        # 7. Generate PDF and JSON reports
        pdf_rpt = client.post(
            "/api/v1/reports/generate",
            headers=hdr,
            json={"scan_id": scan_id, "report_format": "pdf"},
        )
        assert pdf_rpt.status_code == 201
        pdf_dl = client.get(f"/api/v1/reports/{pdf_rpt.json()['id']}/download", headers=hdr)
        assert pdf_dl.status_code == 200
        assert pdf_dl.content.startswith(b"%PDF-")

        json_rpt = client.post(
            "/api/v1/reports/generate",
            headers=hdr,
            json={"scan_id": scan_id, "report_format": "json"},
        )
        assert json_rpt.status_code == 201
        json_dl = client.get(f"/api/v1/reports/{json_rpt.json()['id']}/download", headers=hdr).json()
        assert "Automated assessment does not guarantee" in json_dl["disclaimer"]

        # 8. Fix CORS & Headers in the target lab app, then retest the CORS finding!
        LAB_STATE["fix_cors"] = True
        LAB_STATE["fix_headers"] = True
        cors_finding = next(f for f in findings if "CORS" in f["title"])
        retest_res = client.post(f"/api/v1/findings/{cors_finding['id']}/retest", headers=hdr)
        assert retest_res.status_code == 200
        assert retest_res.json()["outcome"] == "fixed"
        assert retest_res.json()["new_status"] == "fixed"

        # 9. Run a second scan and verify scan-to-scan comparison
        scan2_res = client.post(
            "/api/v1/scans",
            headers=hdr,
            json={
                "project_id": project_id,
                "name": "Post-Fix Verification Scan",
                "target_url": base_url,
                "environment": "staging",
                "scan_profile": "baseline",
                "approved_domains": ["127.0.0.1"],
                "max_crawl_depth": 2,
                "max_pages": 15,
                "max_requests_per_second": 20.0,
                "allow_active_scanning": False,
                "authorization_confirmed": True,
                "auto_start": True,
            },
        )
        assert scan2_res.status_code == 201
        scan2_id = scan2_res.json()["id"]
        cmp_res = client.get(
            "/api/v1/scans/compare",
            headers=hdr,
            params={"baseline_scan_id": scan_id, "current_scan_id": scan2_id},
        )
        assert cmp_res.status_code == 200
        assert len(cmp_res.json()["fixed_findings"]) >= 1

        # 10. Verify Scan Cancellation workflow
        scan3 = client.post(
            "/api/v1/scans",
            headers=hdr,
            json={
                "project_id": project_id,
                "name": "Cancellable Scan",
                "target_url": base_url,
                "environment": "staging",
                "scan_profile": "passive",
                "authorization_confirmed": True,
                "auto_start": False,
            },
        ).json()
        cancel_res = client.post(f"/api/v1/scans/{scan3['id']}/cancel", headers=hdr)
        assert cancel_res.status_code == 200
        assert cancel_res.json()["status"] == "cancelled"
    finally:
        server.should_exit = True
        thread.join(timeout=5)
