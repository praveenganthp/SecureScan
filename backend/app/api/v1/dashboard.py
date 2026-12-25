from collections import defaultdict
from typing import Any, Dict, List, Optional
from urllib.parse import urlparse
from uuid import UUID

from fastapi import APIRouter, Depends
from sqlalchemy import func
from sqlalchemy.orm import Session

from app.core.database import get_db
from app.models import Project, ScanJob, User, Vulnerability
from app.models.enums import ScanStatus, Severity, UserRole, ValidationStatus
from app.schemas.reports import DashboardSummaryOut
from app.security.rbac import get_current_user

router = APIRouter(prefix="/dashboard", tags=["Dashboard"])


@router.get("/summary", response_model=DashboardSummaryOut)
def get_dashboard_summary(
    project_id: Optional[UUID] = None,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> DashboardSummaryOut:
    org_filter = current_user.role != UserRole.SUPER_ADMIN

    proj_q = db.query(Project).filter(Project.is_archived.is_(False))
    scan_q = db.query(ScanJob)
    vuln_q = db.query(Vulnerability)

    if org_filter:
        proj_q = proj_q.filter(Project.organization_id == current_user.organization_id)
        scan_q = scan_q.filter(ScanJob.organization_id == current_user.organization_id)
        vuln_q = vuln_q.filter(Vulnerability.organization_id == current_user.organization_id)

    if project_id:
        proj_q = proj_q.filter(Project.id == project_id)
        scan_q = scan_q.filter(ScanJob.project_id == project_id)
        vuln_q = vuln_q.filter(Vulnerability.project_id == project_id)

    total_projects = proj_q.count()
    scans = scan_q.order_by(ScanJob.created_at.desc()).all()
    vulns = vuln_q.all()

    running_statuses = {
        ScanStatus.VALIDATING_TARGET,
        ScanStatus.INITIALIZING,
        ScanStatus.AUTHENTICATING,
        ScanStatus.DISCOVERING,
        ScanStatus.CRAWLING,
        ScanStatus.PASSIVE_SCANNING,
        ScanStatus.ACTIVE_SCANNING,
        ScanStatus.ANALYZING,
        ScanStatus.GENERATING_REPORT,
    }

    total_completed_scans = sum(1 for s in scans if s.status == ScanStatus.COMPLETED)
    running_scans = sum(1 for s in scans if s.status in running_statuses)
    total_discovered_urls = sum(s.pages_discovered for s in scans)
    total_discovered_endpoints = sum(s.endpoints_discovered for s in scans)

    sev_counts = {s.value: 0 for s in Severity}
    confirmed_findings = 0
    potential_findings = 0
    open_vulnerabilities = 0
    fixed_vulnerabilities = 0
    owasp_buckets: Dict[str, int] = defaultdict(int)
    proj_vuln_counts: Dict[UUID, Dict[str, int]] = defaultdict(lambda: {"open": 0, "critical_high": 0})

    for v in vulns:
        sev_counts[v.severity.value] = sev_counts.get(v.severity.value, 0) + 1
        if v.validation_status == ValidationStatus.CONFIRMED:
            confirmed_findings += 1
        elif v.validation_status in (ValidationStatus.POTENTIAL, ValidationStatus.NEEDS_MANUAL_REVIEW):
            potential_findings += 1

        if v.validation_status == ValidationStatus.FIXED:
            fixed_vulnerabilities += 1
        elif v.validation_status != ValidationStatus.FALSE_POSITIVE:
            open_vulnerabilities += 1
            proj_vuln_counts[v.project_id]["open"] += 1
            if v.severity in (Severity.CRITICAL, Severity.HIGH):
                proj_vuln_counts[v.project_id]["critical_high"] += 1

        owasp_cat = v.owasp_category or v.category or "Uncategorized"
        owasp_buckets[owasp_cat] += 1

    completed_scans = [s for s in scans if s.status == ScanStatus.COMPLETED]
    avg_risk = (
        round(sum(s.risk_score for s in completed_scans) / len(completed_scans), 1)
        if completed_scans
        else 0.0
    )

    vulnerabilities_by_severity = [
        {"severity": k.capitalize(), "key": k, "count": sev_counts[k]}
        for k in ("critical", "high", "medium", "low", "informational")
    ]

    # Trend over time by scan/discovery date
    trend_map: Dict[str, Dict[str, Any]] = {}
    for v in vulns:
        day = v.first_discovered_at.strftime("%Y-%m-%d")
        if day not in trend_map:
            trend_map[day] = {"date": day, "critical": 0, "high": 0, "medium": 0, "low": 0, "total": 0}
        if v.severity.value in trend_map[day]:
            trend_map[day][v.severity.value] += 1
        trend_map[day]["total"] += 1
    vulnerability_trends = [trend_map[k] for k in sorted(trend_map.keys())[-14:]]

    findings_by_owasp = [
        {"category": k, "count": cnt}
        for k, cnt in sorted(owasp_buckets.items(), key=lambda x: x[1], reverse=True)[:8]
    ]

    # Scan activity over dates
    activity_map: Dict[str, Dict[str, Any]] = {}
    for s in scans:
        day = s.created_at.strftime("%Y-%m-%d")
        if day not in activity_map:
            activity_map[day] = {"date": day, "completed": 0, "failed": 0, "total": 0}
        activity_map[day]["total"] += 1
        if s.status == ScanStatus.COMPLETED:
            activity_map[day]["completed"] += 1
        elif s.status == ScanStatus.FAILED:
            activity_map[day]["failed"] += 1
    scan_activity = [activity_map[k] for k in sorted(activity_map.keys())[-14:]]

    projects_by_id = {p.id: p for p in proj_q.all()}
    top_affected_projects = []
    for pid, counts in sorted(proj_vuln_counts.items(), key=lambda x: x[1]["open"], reverse=True)[:5]:
        proj = projects_by_id.get(pid)
        if proj:
            top_affected_projects.append(
                {
                    "project_id": str(pid),
                    "project_name": proj.name,
                    "environment": proj.environment.value,
                    "open_count": counts["open"],
                    "critical_high_count": counts["critical_high"],
                }
            )

    recent_scans: List[Dict[str, Any]] = []
    for s in scans[:8]:
        proj = projects_by_id.get(s.project_id) or db.query(Project).filter(Project.id == s.project_id).first()
        findings_cnt = (
            db.query(func.count(Vulnerability.id))
            .filter(Vulnerability.last_scan_id == s.id)
            .scalar()
            or 0
        )
        recent_scans.append(
            {
                "id": str(s.id),
                "name": s.name,
                "project_id": str(s.project_id),
                "project_name": proj.name if proj else "Unknown",
                "target_domain": urlparse(s.target_url).netloc or s.target_url,
                "scan_date": s.created_at.isoformat(),
                "scan_profile": s.scan_profile.value,
                "status": s.status.value,
                "findings_count": int(findings_cnt),
                "risk_score": s.risk_score,
            }
        )

    return DashboardSummaryOut(
        total_projects=total_projects,
        total_completed_scans=total_completed_scans,
        running_scans=running_scans,
        total_discovered_urls=total_discovered_urls,
        total_discovered_endpoints=total_discovered_endpoints,
        severity_counts=sev_counts,
        confirmed_findings=confirmed_findings,
        potential_findings=potential_findings,
        open_vulnerabilities=open_vulnerabilities,
        fixed_vulnerabilities=fixed_vulnerabilities,
        average_risk_score=avg_risk,
        vulnerabilities_by_severity=vulnerabilities_by_severity,
        vulnerability_trends=vulnerability_trends,
        findings_by_owasp=findings_by_owasp,
        scan_activity=scan_activity,
        top_affected_projects=top_affected_projects,
        recent_scans=recent_scans,
    )
