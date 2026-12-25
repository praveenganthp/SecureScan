import shutil
import subprocess
import tempfile
from pathlib import Path
from typing import Any, Dict, List, Optional
from uuid import UUID

from fastapi import APIRouter, Depends, File, Form, HTTPException, Query, Request, UploadFile, status
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.core.database import get_db
from app.models import (
    FindingComment,
    FindingEvidence,
    Project,
    RemediationAssignment,
    RetestRecord,
    User,
    Vulnerability,
)
from app.models.enums import (
    Confidence,
    FindingSource,
    Severity,
    UserRole,
    ValidationStatus,
)
from app.scanners.dependency.scanner import DependencyScanner
from app.scanners.sast.scanner import SastScanner, safe_extract_zip
from app.schemas.common import PaginatedResponse
from app.schemas.findings import (
    FindingCommentCreate,
    FindingCommentOut,
    FindingUpdateRequest,
    RetestRecordOut,
    VulnerabilityDetailOut,
    VulnerabilityOut,
)
from app.security.rbac import get_client_ip, get_current_user, get_project_or_404, record_audit_log, require_roles
from app.services.retest_service import retest_vulnerability
from app.services.vulnerability_service import compute_finding_risk_score, persist_normalized_findings

router = APIRouter(tags=["Vulnerabilities & Source Analysis"])


def _serialize_vuln(db: Session, v: Vulnerability) -> VulnerabilityOut:
    proj = db.query(Project.name).filter(Project.id == v.project_id).first()
    assignee_name = None
    if v.assigned_to:
        u = db.query(User.full_name).filter(User.id == v.assigned_to).first()
        assignee_name = u[0] if u else None
    return VulnerabilityOut(
        id=v.id,
        finding_key=v.finding_key,
        project_id=v.project_id,
        project_name=proj[0] if proj else None,
        first_scan_id=v.first_scan_id,
        last_scan_id=v.last_scan_id,
        title=v.title,
        category=v.category,
        source_type=v.source_type,
        affected_url=v.affected_url,
        http_method=v.http_method,
        parameter=v.parameter,
        cwe_id=v.cwe_id,
        owasp_category=v.owasp_category,
        wstg_id=v.wstg_id,
        wstg_version=v.wstg_version,
        asvs_id=v.asvs_id,
        asvs_version=v.asvs_version,
        cve_id=v.cve_id,
        cvss_score=v.cvss_score,
        cvss_version=v.cvss_version,
        risk_score=v.risk_score,
        risk_breakdown_json=v.risk_breakdown_json or {},
        severity=v.severity,
        confidence=v.confidence,
        validation_status=v.validation_status,
        status_justification=v.status_justification,
        description=v.description,
        impact=v.impact,
        remediation=v.remediation,
        references_list=v.references_list or [],
        scanner_name=v.scanner_name,
        scanner_version=v.scanner_version,
        retest_status=v.retest_status,
        occurrence_count=v.occurrence_count,
        assigned_to=v.assigned_to,
        assignee_name=assignee_name,
        due_date=v.due_date,
        remediation_notes=v.remediation_notes,
        first_discovered_at=v.first_discovered_at,
        last_observed_at=v.last_observed_at,
    )


def _get_vuln_or_404(db: Session, finding_id: UUID, user: User) -> Vulnerability:
    q = db.query(Vulnerability).filter(Vulnerability.id == finding_id)
    if user.role != UserRole.SUPER_ADMIN:
        q = q.filter(Vulnerability.organization_id == user.organization_id)
    v = q.first()
    if not v:
        raise HTTPException(status_code=404, detail="Vulnerability finding not found")
    return v


@router.get("/findings", response_model=PaginatedResponse[VulnerabilityOut])
def list_findings(
    project_id: Optional[UUID] = None,
    scan_id: Optional[UUID] = None,
    severity: Optional[Severity] = None,
    validation_status: Optional[ValidationStatus] = None,
    source_type: Optional[FindingSource] = None,
    search: Optional[str] = None,
    page: int = Query(1, ge=1),
    page_size: int = Query(25, ge=1, le=100),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> PaginatedResponse[VulnerabilityOut]:
    q = db.query(Vulnerability)
    if current_user.role != UserRole.SUPER_ADMIN:
        q = q.filter(Vulnerability.organization_id == current_user.organization_id)
    if project_id:
        q = q.filter(Vulnerability.project_id == project_id)
    if scan_id:
        q = q.filter((Vulnerability.last_scan_id == scan_id) | (Vulnerability.first_scan_id == scan_id))
    if severity:
        q = q.filter(Vulnerability.severity == severity)
    if validation_status:
        q = q.filter(Vulnerability.validation_status == validation_status)
    if source_type:
        q = q.filter(Vulnerability.source_type == source_type)
    if search:
        s = f"%{search.strip()}%"
        q = q.filter((Vulnerability.title.ilike(s)) | (Vulnerability.affected_url.ilike(s)) | (Vulnerability.finding_key.ilike(s)))

    total = q.count()
    rows = q.order_by(Vulnerability.risk_score.desc(), Vulnerability.last_observed_at.desc()).offset((page - 1) * page_size).limit(page_size).all()
    return PaginatedResponse(items=[_serialize_vuln(db, r) for r in rows], total=total, page=page, page_size=page_size)


@router.get("/findings/{finding_id}", response_model=VulnerabilityDetailOut)
def get_finding_detail(
    finding_id: UUID,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> VulnerabilityDetailOut:
    v = _get_vuln_or_404(db, finding_id, current_user)
    base = _serialize_vuln(db, v)
    evidence = (
        db.query(FindingEvidence)
        .filter(FindingEvidence.vulnerability_id == v.id)
        .order_by(FindingEvidence.captured_at.desc())
        .all()
    )
    comments_rows = (
        db.query(FindingComment)
        .filter(FindingComment.vulnerability_id == v.id)
        .order_by(FindingComment.created_at.asc())
        .all()
    )
    comments_out: List[FindingCommentOut] = []
    for c in comments_rows:
        author = db.query(User.full_name).filter(User.id == c.author_id).first() if c.author_id else None
        comments_out.append(
            FindingCommentOut(
                id=c.id,
                author_id=c.author_id,
                author_name=author[0] if author else "System",
                body=c.body,
                created_at=c.created_at,
            )
        )
    retests = (
        db.query(RetestRecord)
        .filter(RetestRecord.vulnerability_id == v.id)
        .order_by(RetestRecord.tested_at.desc())
        .all()
    )
    return VulnerabilityDetailOut(
        **base.model_dump(),
        evidence_items=evidence,
        comments=comments_out,
        retests=retests,
    )


@router.patch("/findings/{finding_id}", response_model=VulnerabilityOut)
def update_finding(
    finding_id: UUID,
    payload: FindingUpdateRequest,
    request: Request,
    current_user: User = Depends(require_roles(UserRole.ORG_ADMIN, UserRole.SECURITY_ENGINEER, UserRole.DEVELOPER)),
    db: Session = Depends(get_db),
) -> VulnerabilityOut:
    v = _get_vuln_or_404(db, finding_id, current_user)
    project = db.query(Project).filter(Project.id == v.project_id).first()

    if payload.validation_status is not None:
        # False positive / accepted risk require justification
        if payload.validation_status in (ValidationStatus.FALSE_POSITIVE, ValidationStatus.ACCEPTED_RISK):
            if not (payload.status_justification and payload.status_justification.strip()):
                raise HTTPException(
                    status_code=400,
                    detail="Justification is required when marking a finding as False Positive or Accepted Risk.",
                )
        v.validation_status = payload.validation_status
        if payload.status_justification is not None:
            v.status_justification = payload.status_justification.strip()
        if project:
            v.risk_score = compute_finding_risk_score(v.severity, v.confidence, project.environment, v.validation_status)

    if payload.assigned_to is not None:
        assignee = db.query(User).filter(User.id == payload.assigned_to, User.organization_id == v.organization_id).first()
        if not assignee:
            raise HTTPException(status_code=404, detail="Assignee user not found in organization")
        v.assigned_to = assignee.id
        db.add(
            RemediationAssignment(
                vulnerability_id=v.id,
                assigned_to=assignee.id,
                assigned_by=current_user.id,
                due_date=payload.due_date or v.due_date,
                notes=payload.remediation_notes,
            )
        )

    if payload.due_date is not None:
        v.due_date = payload.due_date
    if payload.remediation_notes is not None:
        v.remediation_notes = payload.remediation_notes

    record_audit_log(
        db,
        action="finding.update",
        resource_type="vulnerability",
        resource_id=str(v.id),
        user=current_user,
        details={"validation_status": v.validation_status.value},
        ip_address=get_client_ip(request),
    )
    db.commit()
    db.refresh(v)
    return _serialize_vuln(db, v)


@router.post("/findings/{finding_id}/comments", response_model=FindingCommentOut, status_code=status.HTTP_201_CREATED)
def add_finding_comment(
    finding_id: UUID,
    payload: FindingCommentCreate,
    current_user: User = Depends(require_roles(UserRole.ORG_ADMIN, UserRole.SECURITY_ENGINEER, UserRole.DEVELOPER)),
    db: Session = Depends(get_db),
) -> FindingCommentOut:
    v = _get_vuln_or_404(db, finding_id, current_user)
    comment = FindingComment(vulnerability_id=v.id, author_id=current_user.id, body=payload.body.strip())
    db.add(comment)
    db.commit()
    db.refresh(comment)
    return FindingCommentOut(
        id=comment.id,
        author_id=comment.author_id,
        author_name=current_user.full_name,
        body=comment.body,
        created_at=comment.created_at,
    )


@router.post("/findings/{finding_id}/retest", response_model=RetestRecordOut)
def trigger_finding_retest(
    finding_id: UUID,
    request: Request,
    current_user: User = Depends(require_roles(UserRole.ORG_ADMIN, UserRole.SECURITY_ENGINEER, UserRole.DEVELOPER)),
    db: Session = Depends(get_db),
) -> RetestRecordOut:
    v = _get_vuln_or_404(db, finding_id, current_user)
    record = retest_vulnerability(db, vuln=v, user=current_user)
    record_audit_log(
        db,
        action="finding.retest",
        resource_type="vulnerability",
        resource_id=str(v.id),
        user=current_user,
        details={"outcome": record.outcome, "new_status": record.new_status},
        ip_address=get_client_ip(request),
    )
    db.commit()
    return record


# --- Optional Source Code (SAST) & Dependency (SCA) Assessment ---

@router.post("/sast-sca/upload-zip")
def run_source_zip_analysis(
    request: Request,
    project_id: UUID = Form(...),
    archive: UploadFile = File(...),
    current_user: User = Depends(require_roles(UserRole.ORG_ADMIN, UserRole.SECURITY_ENGINEER)),
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    settings = get_settings()
    project = get_project_or_404(db, project_id, current_user)
    if not archive.filename or not archive.filename.lower().endswith(".zip"):
        raise HTTPException(status_code=400, detail="Only .zip source archives are supported")

    max_bytes = settings.MAX_UPLOAD_ARCHIVE_MB * 1024 * 1024
    raw_bytes = archive.file.read(max_bytes + 1)
    if len(raw_bytes) > max_bytes:
        raise HTTPException(status_code=400, detail=f"Archive exceeds {settings.MAX_UPLOAD_ARCHIVE_MB} MB limit")

    with tempfile.TemporaryDirectory(prefix="securescan_src_") as tmp_dir:
        tmp_path = Path(tmp_dir)
        zip_path = tmp_path / "source.zip"
        extract_dir = tmp_path / "extracted"
        extract_dir.mkdir(parents=True, exist_ok=True)
        zip_path.write_bytes(raw_bytes)
        try:
            safe_extract_zip(zip_path, extract_dir)
        except Exception as exc:
            raise HTTPException(status_code=400, detail=f"Invalid archive: {exc}") from exc

        sast_res = SastScanner().scan_directory(extract_dir, project.name)
        sca_res = DependencyScanner().scan_directory(extract_dir, project.name)

    combined = sast_res.findings + sca_res.findings
    persisted = persist_normalized_findings(db, project=project, scan=None, findings=combined)
    limitations = [
        {"scanner": l.scanner, "reason": l.reason, "impact": l.impact}
        for l in (sast_res.limitations + sca_res.limitations)
    ]

    record_audit_log(
        db,
        action="sast_sca.zip_scan",
        resource_type="project",
        resource_id=str(project.id),
        user=current_user,
        details={"findings_count": len(persisted)},
        ip_address=get_client_ip(request),
    )
    db.commit()

    return {
        "project_id": str(project.id),
        "sast_engine": sast_res.scanner_name,
        "sca_engine": sca_res.scanner_name,
        "findings_count": len(persisted),
        "sast_findings": len(sast_res.findings),
        "sca_findings": len(sca_res.findings),
        "limitations": limitations,
    }


@router.post("/sast-sca/git-scan")
def run_git_repo_analysis(
    request: Request,
    project_id: UUID = Form(...),
    repo_url: str = Form(...),
    branch: str = Form("main"),
    current_user: User = Depends(require_roles(UserRole.ORG_ADMIN, UserRole.SECURITY_ENGINEER)),
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    project = get_project_or_404(db, project_id, current_user)
    if not repo_url.startswith(("https://", "http://")):
        raise HTTPException(status_code=400, detail="Only http/https Git repository URLs are permitted")

    git_bin = shutil.which("git")
    if not git_bin:
        raise HTTPException(status_code=500, detail="git CLI is not installed in worker environment")

    with tempfile.TemporaryDirectory(prefix="securescan_git_") as tmp_dir:
        clone_dir = Path(tmp_dir) / "repo"
        try:
            proc = subprocess.run(
                [git_bin, "clone", "--depth", "1", "--branch", branch, "--config", "core.hooksPath=/dev/null", repo_url, str(clone_dir)],
                capture_output=True,
                text=True,
                timeout=90,
            )
            if proc.returncode != 0:
                raise HTTPException(status_code=400, detail=f"Git clone failed: {proc.stderr.strip()[:300]}")
        except HTTPException:
            raise
        except Exception as exc:
            raise HTTPException(status_code=400, detail=f"Git clone error: {exc}") from exc

        sast_res = SastScanner().scan_directory(clone_dir, project.name)
        sca_res = DependencyScanner().scan_directory(clone_dir, project.name)

    combined = sast_res.findings + sca_res.findings
    persisted = persist_normalized_findings(db, project=project, scan=None, findings=combined)
    limitations = [
        {"scanner": l.scanner, "reason": l.reason, "impact": l.impact}
        for l in (sast_res.limitations + sca_res.limitations)
    ]

    record_audit_log(
        db,
        action="sast_sca.git_scan",
        resource_type="project",
        resource_id=str(project.id),
        user=current_user,
        details={"repo_url": repo_url, "branch": branch, "findings_count": len(persisted)},
        ip_address=get_client_ip(request),
    )
    db.commit()

    return {
        "project_id": str(project.id),
        "sast_engine": sast_res.scanner_name,
        "sca_engine": sca_res.scanner_name,
        "findings_count": len(persisted),
        "sast_findings": len(sast_res.findings),
        "sca_findings": len(sca_res.findings),
        "limitations": limitations,
    }
