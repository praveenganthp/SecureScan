from datetime import datetime, timezone
from typing import List, Set
from urllib.parse import urlparse
from uuid import UUID

from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.models import AuthenticationProfile, Project, RetestRecord, ScanConfiguration, ScanJob, User, Vulnerability
from app.models.enums import ValidationStatus
from app.scanners.api_security.scanner import APISecurityScanner
from app.scanners.custom_checks.scanner import CustomChecksScanner
from app.scanners.interfaces.base import DiscoveredEndpointResult, DiscoveredPageResult, ScanContextData
from app.security.encryption import decrypt_json
from app.security.scope import normalize_url
from app.security.ssrf import SSRFBlockedError, validate_target_url
from app.services.vulnerability_service import compute_finding_fingerprint, compute_finding_risk_score


def retest_vulnerability(
    db: Session,
    *,
    vuln: Vulnerability,
    user: User,
) -> RetestRecord:
    """Re-run targeted security checks against a finding's affected URL and update status honestly."""
    settings = get_settings()
    project = db.query(Project).filter(Project.id == vuln.project_id).first()
    prev_status = vuln.validation_status.value

    if not vuln.affected_url.startswith(("http://", "https://")):
        record = RetestRecord(
            vulnerability_id=vuln.id,
            triggered_by=user.id,
            previous_status=prev_status,
            new_status=prev_status,
            outcome="error",
            details="Targeted HTTP retest is only supported for URL-based DAST/API/Custom findings. Re-upload source archive for SAST/SCA re-verification.",
        )
        db.add(record)
        db.commit()
        db.refresh(record)
        return record

    try:
        target_info = validate_target_url(
            vuln.affected_url,
            allow_local_override=settings.ALLOW_LOCAL_SCAN_TARGETS,
        )
    except SSRFBlockedError as exc:
        record = RetestRecord(
            vulnerability_id=vuln.id,
            triggered_by=user.id,
            previous_status=prev_status,
            new_status=prev_status,
            outcome="error",
            details=f"Retest blocked by SSRF policy: {exc}",
        )
        db.add(record)
        db.commit()
        db.refresh(record)
        return record

    # Load previous scan config if available for active/auth settings
    last_scan = db.query(ScanJob).filter(ScanJob.id == vuln.last_scan_id).first() if vuln.last_scan_id else None
    config = db.query(ScanConfiguration).filter(ScanConfiguration.id == last_scan.config_id).first() if last_scan else None
    auth_profile = (
        db.query(AuthenticationProfile).filter(AuthenticationProfile.id == config.auth_profile_id).first()
        if config and config.auth_profile_id
        else None
    )
    auth_secrets = decrypt_json(auth_profile.encrypted_credentials) if (auth_profile and auth_profile.encrypted_credentials) else {}
    session_headers = {}
    known_secrets = []
    if auth_secrets.get("bearer_token"):
        session_headers["Authorization"] = f"Bearer {auth_secrets['bearer_token']}"
        known_secrets.append(str(auth_secrets["bearer_token"]))
    if isinstance(auth_secrets.get("custom_headers"), dict):
        session_headers.update({str(k): str(v) for k, v in auth_secrets["custom_headers"].items()})
        known_secrets.extend(str(v) for v in auth_secrets["custom_headers"].values())
    if isinstance(auth_secrets.get("secondary_account_headers"), dict):
        known_secrets.extend(str(v) for v in auth_secrets["secondary_account_headers"].values())

    ctx = ScanContextData(
        scan_id=str(last_scan.id) if last_scan else str(vuln.id),
        target_url=target_info.normalized_url,
        approved_domains=[target_info.hostname],
        include_patterns=[],
        exclude_patterns=[],
        approved_api_paths=[],
        max_crawl_depth=1,
        max_pages=5,
        rate_limit_rps=5.0,
        duration_limit_seconds=60,
        allow_active_scanning=bool(config.allow_active_scanning) if config else False,
        scan_profile="retest",
        allow_local_targets=settings.ALLOW_LOCAL_SCAN_TARGETS,
        auth_method=auth_profile.auth_method.value if auth_profile else "none",
        auth_secrets=auth_secrets,
        session_headers=session_headers,
        known_secrets=known_secrets,
        discovered_pages=[
            DiscoveredPageResult(
                url=target_info.normalized_url,
                normalized_url=normalize_url(target_info.normalized_url),
                crawl_status="crawled",
            )
        ],
        discovered_endpoints=[
            DiscoveredEndpointResult(
                url=target_info.normalized_url,
                path=urlparse(target_info.normalized_url).path or "/",
                http_method=vuln.http_method or "GET",
                source="retest",
                auth_required=True,
            )
        ],
    )

    custom_res = CustomChecksScanner().run(ctx)
    api_res = APISecurityScanner().run(ctx)
    combined = custom_res.findings + api_res.findings

    matched_fps: Set[str] = {compute_finding_fingerprint(vuln.project_id, f) for f in combined}
    matched_titles = {(f.title.lower(), (f.cwe_id or "").upper()) for f in combined}
    still_present = (
        vuln.fingerprint in matched_fps
        or (vuln.title.lower(), (vuln.cwe_id or "").upper()) in matched_titles
    )

    if still_present:
        new_status = ValidationStatus.REOPENED if vuln.validation_status == ValidationStatus.FIXED else vuln.validation_status
        vuln.validation_status = new_status
        vuln.retest_status = "still_open"
        vuln.last_observed_at = datetime.now(timezone.utc)
        outcome = "still_open"
        details = f"Targeted retest still observed '{vuln.title}' on {target_info.normalized_url}."
    else:
        vuln.validation_status = ValidationStatus.FIXED
        vuln.retest_status = "fixed"
        outcome = "fixed"
        details = f"Targeted retest verified '{vuln.title}' was no longer detected on {target_info.normalized_url}."

    if project:
        vuln.risk_score = compute_finding_risk_score(
            vuln.severity, vuln.confidence, project.environment, vuln.validation_status
        )

    record = RetestRecord(
        vulnerability_id=vuln.id,
        scan_id=last_scan.id if last_scan else None,
        triggered_by=user.id,
        previous_status=prev_status,
        new_status=vuln.validation_status.value,
        outcome=outcome,
        details=details,
    )
    db.add(record)
    db.commit()
    db.refresh(record)
    return record


def compare_project_scans(
    db: Session,
    *,
    baseline_scan: ScanJob,
    current_scan: ScanJob,
) -> dict:
    base_vulns = db.query(Vulnerability).filter(Vulnerability.first_scan_id == baseline_scan.id).all()
    curr_vulns = db.query(Vulnerability).filter(Vulnerability.last_scan_id == current_scan.id).all()

    base_map = {v.fingerprint: v for v in base_vulns}
    curr_map = {v.fingerprint: v for v in curr_vulns}

    fixed: List[Vulnerability] = []
    still_open: List[Vulnerability] = []
    reopened: List[Vulnerability] = []
    newly_discovered: List[Vulnerability] = []

    for fp, bv in base_map.items():
        if fp not in curr_map or curr_map[fp].validation_status == ValidationStatus.FIXED:
            fixed.append(bv)
        else:
            cv = curr_map[fp]
            if cv.validation_status == ValidationStatus.REOPENED:
                reopened.append(cv)
            else:
                still_open.append(cv)

    for fp, cv in curr_map.items():
        if fp not in base_map:
            newly_discovered.append(cv)

    return {
        "baseline_scan_id": baseline_scan.id,
        "current_scan_id": current_scan.id,
        "baseline_risk_score": baseline_scan.risk_score,
        "current_risk_score": current_scan.risk_score,
        "risk_score_delta": round(current_scan.risk_score - baseline_scan.risk_score, 1),
        "fixed_findings": fixed,
        "still_open_findings": still_open,
        "reopened_findings": reopened,
        "newly_discovered_findings": newly_discovered,
    }
