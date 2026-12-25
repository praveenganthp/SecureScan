from pathlib import Path
from typing import Optional
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from fastapi.responses import FileResponse
from sqlalchemy.orm import Session

from app.core.database import get_db
from app.models import Project, ScanJob, ScanReport, User
from app.models.enums import ReportFormat, UserRole
from app.reports.generator import generate_report_file
from app.schemas.common import PaginatedResponse
from app.schemas.reports import ReportGenerateRequest, ScanReportOut
from app.security.rbac import get_client_ip, get_current_user, record_audit_log, require_roles

router = APIRouter(prefix="/reports", tags=["Reports"])

MEDIA_TYPES = {
    ReportFormat.PDF: "application/pdf",
    ReportFormat.HTML: "text/html",
    ReportFormat.CSV: "text/csv",
    ReportFormat.JSON: "application/json",
}


def _serialize_report(db: Session, r: ScanReport) -> ScanReportOut:
    proj = db.query(Project.name).filter(Project.id == r.project_id).first()
    return ScanReportOut(
        id=r.id,
        report_identifier=r.report_identifier,
        project_id=r.project_id,
        project_name=proj[0] if proj else None,
        scan_id=r.scan_id,
        title=r.title,
        report_format=r.report_format,
        classification=r.classification,
        file_size_bytes=r.file_size_bytes,
        summary_snapshot=r.summary_snapshot or {},
        created_at=r.created_at,
    )


@router.get("", response_model=PaginatedResponse[ScanReportOut])
def list_reports(
    project_id: Optional[UUID] = None,
    page: int = Query(1, ge=1),
    page_size: int = Query(20, ge=1, le=100),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> PaginatedResponse[ScanReportOut]:
    q = db.query(ScanReport)
    if current_user.role != UserRole.SUPER_ADMIN:
        q = q.filter(ScanReport.organization_id == current_user.organization_id)
    if project_id:
        q = q.filter(ScanReport.project_id == project_id)
    total = q.count()
    rows = q.order_by(ScanReport.created_at.desc()).offset((page - 1) * page_size).limit(page_size).all()
    return PaginatedResponse(items=[_serialize_report(db, r) for r in rows], total=total, page=page, page_size=page_size)


@router.get("/{report_id}", response_model=ScanReportOut)
def get_report(
    report_id: UUID,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> ScanReportOut:
    q = db.query(ScanReport).filter(ScanReport.id == report_id)
    if current_user.role != UserRole.SUPER_ADMIN:
        q = q.filter(ScanReport.organization_id == current_user.organization_id)
    r = q.first()
    if not r:
        raise HTTPException(status_code=404, detail="Report not found")
    return _serialize_report(db, r)


@router.post("/generate", response_model=ScanReportOut, status_code=status.HTTP_201_CREATED)
def generate_report(
    payload: ReportGenerateRequest,
    request: Request,
    current_user: User = Depends(require_roles(UserRole.ORG_ADMIN, UserRole.SECURITY_ENGINEER, UserRole.DEVELOPER)),
    db: Session = Depends(get_db),
) -> ScanReportOut:
    q = db.query(ScanJob).filter(ScanJob.id == payload.scan_id)
    if current_user.role != UserRole.SUPER_ADMIN:
        q = q.filter(ScanJob.organization_id == current_user.organization_id)
    scan = q.first()
    if not scan:
        raise HTTPException(status_code=404, detail="Scan job not found")

    report = generate_report_file(
        db,
        scan=scan,
        report_format=payload.report_format,
        title=payload.title,
        classification=payload.classification,
        generated_by_id=current_user.id,
    )
    record_audit_log(
        db,
        action="report.generate",
        resource_type="scan_report",
        resource_id=str(report.id),
        user=current_user,
        details={"format": payload.report_format.value, "scan_id": str(scan.id)},
        ip_address=get_client_ip(request),
    )
    db.commit()
    return _serialize_report(db, report)


@router.get("/{report_id}/download")
def download_report(
    report_id: UUID,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> FileResponse:
    q = db.query(ScanReport).filter(ScanReport.id == report_id)
    if current_user.role != UserRole.SUPER_ADMIN:
        q = q.filter(ScanReport.organization_id == current_user.organization_id)
    report = q.first()
    if not report:
        raise HTTPException(status_code=404, detail="Report not found")
    p = Path(report.file_path)
    if not p.exists():
        raise HTTPException(status_code=404, detail="Report artifact file missing on disk")
    return FileResponse(
        path=str(p),
        media_type=MEDIA_TYPES.get(report.report_format, "application/octet-stream"),
        filename=f"{report.report_identifier}.{report.report_format.value}",
    )
