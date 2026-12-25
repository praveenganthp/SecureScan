import shutil
import smtplib
from datetime import datetime, timedelta, timezone
from email.message import EmailMessage
from pathlib import Path
from typing import Any, Dict, List
import os

import httpx
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.models import Organization, ScanJob, Vulnerability
from app.models.enums import Severity
from app.scanners.zap.adapter import ZapScannerAdapter


def notify_critical_findings(
    db: Session,
    *,
    org: Organization,
    scan: ScanJob,
    findings: List[Vulnerability],
) -> Dict[str, Any]:
    """Send optional webhook and/or email notifications when critical findings are persisted."""
    criticals = [f for f in findings if f.severity == Severity.CRITICAL]
    if not criticals:
        return {"sent": False, "reason": "no_critical_findings"}

    settings = get_settings()
    results: Dict[str, Any] = {"critical_count": len(criticals), "webhook_sent": False, "email_sent": False}

    if org.critical_alert_webhook_url:
        try:
            payload = {
                "event": "securescan.critical_findings",
                "organization": org.name,
                "scan_id": str(scan.id),
                "scan_name": scan.name,
                "target_url": scan.target_url,
                "critical_count": len(criticals),
                "findings": [
                    {"finding_key": f.finding_key, "title": f.title, "affected_url": f.affected_url}
                    for f in criticals[:10]
                ],
            }
            with httpx.Client(timeout=6.0) as client:
                r = client.post(org.critical_alert_webhook_url, json=payload)
                results["webhook_sent"] = r.status_code < 400
        except Exception as exc:
            results["webhook_error"] = str(exc)

    if org.critical_alert_email and settings.SMTP_HOST:
        try:
            msg = EmailMessage()
            msg["Subject"] = f"[SecureScan] {len(criticals)} Critical Finding(s) on {scan.target_url}"
            msg["From"] = settings.SMTP_FROM_EMAIL
            msg["To"] = org.critical_alert_email
            lines = [f"- {f.finding_key}: {f.title} ({f.affected_url})" for f in criticals[:10]]
            msg.set_content(
                f"SecureScan detected {len(criticals)} Critical vulnerability finding(s) during '{scan.name}'.\n\n"
                + "\n".join(lines)
            )
            with smtplib.SMTP(settings.SMTP_HOST, settings.SMTP_PORT, timeout=8) as server:
                if settings.SMTP_USERNAME:
                    server.starttls()
                    server.login(settings.SMTP_USERNAME, settings.SMTP_PASSWORD)
                server.send_message(msg)
            results["email_sent"] = True
        except Exception as exc:
            results["email_error"] = str(exc)

    return results


def apply_organization_retention(db: Session, org: Organization) -> Dict[str, int]:
    """Delete scan jobs older than org.data_retention_days while keeping audit logs."""
    days = max(7, int(org.data_retention_days or 365))
    cutoff = datetime.now(timezone.utc) - timedelta(days=days)
    old_scans = (
        db.query(ScanJob)
        .filter(ScanJob.organization_id == org.id, ScanJob.created_at < cutoff)
        .all()
    )
    deleted_count = 0
    for s in old_scans:
        db.delete(s)
        deleted_count += 1
    db.commit()
    return {"retention_days": days, "scans_pruned": deleted_count}


def get_scanner_health_summary() -> Dict[str, Any]:
    import subprocess
    import redis

    settings = get_settings()
    zap = ZapScannerAdapter().check_health()

    semgrep_bin = shutil.which("semgrep") or str(Path(os.sys.executable).parent / "semgrep")
    semgrep_info: Dict[str, Any] = {"available": False}
    if Path(semgrep_bin).exists() or shutil.which("semgrep"):
        try:
            p = subprocess.run([semgrep_bin, "--version"], capture_output=True, text=True, timeout=8)
            semgrep_info = {"available": p.returncode == 0, "version": p.stdout.strip()}
        except Exception as exc:
            semgrep_info = {"available": False, "error": str(exc)}

    pip_audit_bin = shutil.which("pip-audit") or str(Path(os.sys.executable).parent / "pip-audit")
    pip_audit_info: Dict[str, Any] = {"available": False}
    if Path(pip_audit_bin).exists() or shutil.which("pip-audit"):
        try:
            p = subprocess.run([pip_audit_bin, "--version"], capture_output=True, text=True, timeout=8)
            pip_audit_info = {"available": p.returncode == 0, "version": p.stdout.strip()}
        except Exception as exc:
            pip_audit_info = {"available": False, "error": str(exc)}

    npm_bin = shutil.which("npm")
    npm_info: Dict[str, Any] = {"available": False}
    if npm_bin:
        try:
            p = subprocess.run([npm_bin, "--version"], capture_output=True, text=True, timeout=8)
            npm_info = {"available": p.returncode == 0, "version": p.stdout.strip()}
        except Exception as exc:
            npm_info = {"available": False, "error": str(exc)}

    redis_ok = False
    try:
        r = redis.Redis.from_url(settings.REDIS_URL, decode_responses=True)
        redis_ok = bool(r.ping())
        r.close()
    except Exception:
        redis_ok = False

    workers: Dict[str, Any] = {"available": False, "workers": []}
    try:
        from app.workers.scan_tasks import celery_app

        insp = celery_app.control.inspect(timeout=0.8)
        ping = insp.ping() if insp else None
        if ping:
            workers = {"available": True, "workers": list(ping.keys())}
    except Exception:
        pass

    return {
        "owasp_zap": zap,
        "semgrep": semgrep_info,
        "pip_audit": pip_audit_info,
        "npm_audit": npm_info,
        "redis": {"available": redis_ok},
        "celery_workers": workers,
    }


def generate_github_actions_workflow(project_name: str, api_base_url: str, project_id: str) -> str:
    return f"""name: SecureScan Security Assessment ({project_name})

on:
  push:
    branches: [ main, staging ]
  pull_request:
    branches: [ main ]
  schedule:
    - cron: '0 3 * * 1'

jobs:
  securescan-sast-dast:
    runs-on: ubuntu-latest
    steps:
      - name: Checkout repository
        uses: actions/checkout@v4

      - name: Package repository for SecureScan SAST & SCA
        run: zip -r source-bundle.zip . -x "*.git*" "node_modules/*" ".venv/*"

      - name: Trigger SecureScan SAST + SCA Assessment
        env:
          SECURESCAN_TOKEN: ${{{{ secrets.SECURESCAN_API_TOKEN }}}}
        run: |
          curl -fsS -X POST "{api_base_url}/api/v1/sast-sca/upload-zip" \\
            -H "Authorization: Bearer $SECURESCAN_TOKEN" \\
            -F "project_id={project_id}" \\
            -F "archive=@source-bundle.zip"
"""
