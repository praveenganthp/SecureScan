from datetime import datetime, timezone
from typing import Any, Dict, List, Optional
from uuid import UUID

from fastapi import APIRouter, BackgroundTasks, Depends, HTTPException, Query, Request, status
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from app.api.v1.scans import _dispatch_scan, _serialize_scan
from app.core.config import get_settings
from app.core.database import get_db
from app.models import (
    Organization,
    ScanConfiguration,
    ScanJob,
    ScanPolicy,
    ScanStage,
    ScheduledScan,
    User,
)
from app.models.enums import ProjectEnvironment, ScanProfile, ScanStatus, UserRole
from app.schemas.scans import ScanJobOut
from app.security.rbac import get_client_ip, get_current_user, get_project_or_404, record_audit_log, require_roles
from app.security.scope import DEFAULT_DESTRUCTIVE_EXCLUSIONS
from app.security.ssrf import SSRFBlockedError, validate_target_url
from app.services.enterprise_ops_service import (
    apply_organization_retention,
    generate_github_actions_workflow,
    get_scanner_health_summary,
)
from app.workers.scan_tasks import STAGE_SEQUENCE

router = APIRouter(tags=["Enterprise Operations"])


# ---------------------------------------------------------------------------
# Pydantic schemas
# ---------------------------------------------------------------------------


class ScanPolicyCreate(BaseModel):
    project_id: Optional[UUID] = None
    name: str = Field(min_length=2, max_length=200)
    description: Optional[str] = None
    scan_profile: ScanProfile = ScanProfile.STANDARD
    max_crawl_depth: int = Field(default=3, ge=1, le=10)
    max_pages: int = Field(default=100, ge=1, le=5000)
    max_requests_per_second: float = Field(default=5.0, ge=0.5, le=50.0)
    allow_active_scanning: bool = False
    zap_ajax_spider: bool = False
    exclude_patterns: List[str] = Field(default_factory=list)


class ScanPolicyOut(BaseModel):
    id: UUID
    organization_id: UUID
    project_id: Optional[UUID]
    name: str
    description: Optional[str]
    scan_profile: ScanProfile
    max_crawl_depth: int
    max_pages: int
    max_requests_per_second: float
    allow_active_scanning: bool
    zap_ajax_spider: bool
    exclude_patterns: List[str]
    created_at: datetime

    model_config = {"from_attributes": True}


class ScheduledScanCreate(BaseModel):
    project_id: UUID
    auth_profile_id: Optional[UUID] = None
    policy_id: Optional[UUID] = None
    name: str = Field(min_length=2, max_length=200)
    target_url: str = Field(min_length=8, max_length=1024)
    environment: ProjectEnvironment = ProjectEnvironment.STAGING
    scan_profile: ScanProfile = ScanProfile.BASELINE
    cron_expression: str = Field(default="0 2 * * 1", min_length=5, max_length=64)
    allow_active_scanning: bool = False
    is_enabled: bool = True


class ScheduledScanUpdate(BaseModel):
    name: Optional[str] = Field(default=None, min_length=2, max_length=200)
    cron_expression: Optional[str] = Field(default=None, min_length=5, max_length=64)
    is_enabled: Optional[bool] = None
    allow_active_scanning: Optional[bool] = None
    policy_id: Optional[UUID] = None


class ScheduledScanOut(BaseModel):
    id: UUID
    organization_id: UUID
    project_id: UUID
    auth_profile_id: Optional[UUID]
    policy_id: Optional[UUID]
    name: str
    target_url: str
    environment: ProjectEnvironment
    scan_profile: ScanProfile
    cron_expression: str
    allow_active_scanning: bool
    is_enabled: bool
    last_run_at: Optional[datetime]
    next_run_at: Optional[datetime]
    created_at: datetime

    model_config = {"from_attributes": True}


class OrganizationSettingsOut(BaseModel):
    id: UUID
    name: str
    slug: str
    data_retention_days: int
    critical_alert_email: Optional[str]
    critical_alert_webhook_url: Optional[str]

    model_config = {"from_attributes": True}


class OrganizationSettingsUpdate(BaseModel):
    data_retention_days: Optional[int] = Field(default=None, ge=7, le=3650)
    critical_alert_email: Optional[str] = Field(default=None, max_length=255)
    critical_alert_webhook_url: Optional[str] = Field(default=None, max_length=1024)


# ---------------------------------------------------------------------------
# Scan Policies
# ---------------------------------------------------------------------------


@router.get("/policies", response_model=List[ScanPolicyOut])
def list_scan_policies(
    project_id: Optional[UUID] = None,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> List[ScanPolicyOut]:
    q = db.query(ScanPolicy)
    if current_user.role != UserRole.SUPER_ADMIN:
        q = q.filter(ScanPolicy.organization_id == current_user.organization_id)
    if project_id:
        q = q.filter((ScanPolicy.project_id == project_id) | (ScanPolicy.project_id.is_(None)))
    return q.order_by(ScanPolicy.created_at.desc()).all()


@router.post("/policies", response_model=ScanPolicyOut, status_code=status.HTTP_201_CREATED)
def create_scan_policy(
    payload: ScanPolicyCreate,
    request: Request,
    current_user: User = Depends(require_roles(UserRole.ORG_ADMIN, UserRole.SECURITY_ENGINEER)),
    db: Session = Depends(get_db),
) -> ScanPolicyOut:
    org_id = current_user.organization_id
    if payload.project_id:
        project = get_project_or_404(db, payload.project_id, current_user)
        org_id = project.organization_id

    allow_active = payload.allow_active_scanning and payload.scan_profile != ScanProfile.PASSIVE
    policy = ScanPolicy(
        organization_id=org_id,
        project_id=payload.project_id,
        name=payload.name.strip(),
        description=payload.description,
        scan_profile=payload.scan_profile,
        max_crawl_depth=payload.max_crawl_depth,
        max_pages=payload.max_pages,
        max_requests_per_second=payload.max_requests_per_second,
        allow_active_scanning=allow_active,
        zap_ajax_spider=payload.zap_ajax_spider,
        exclude_patterns=list(dict.fromkeys(payload.exclude_patterns or [])),
    )
    db.add(policy)
    record_audit_log(
        db,
        action="policy.create",
        resource_type="scan_policy",
        user=current_user,
        details={"name": policy.name, "profile": policy.scan_profile.value},
        ip_address=get_client_ip(request),
    )
    db.commit()
    db.refresh(policy)
    return policy


@router.delete("/policies/{policy_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_scan_policy(
    policy_id: UUID,
    request: Request,
    current_user: User = Depends(require_roles(UserRole.ORG_ADMIN, UserRole.SECURITY_ENGINEER)),
    db: Session = Depends(get_db),
) -> None:
    q = db.query(ScanPolicy).filter(ScanPolicy.id == policy_id)
    if current_user.role != UserRole.SUPER_ADMIN:
        q = q.filter(ScanPolicy.organization_id == current_user.organization_id)
    policy = q.first()
    if not policy:
        raise HTTPException(status_code=404, detail="Scan policy not found")
    db.delete(policy)
    record_audit_log(
        db,
        action="policy.delete",
        resource_type="scan_policy",
        resource_id=str(policy_id),
        user=current_user,
        ip_address=get_client_ip(request),
    )
    db.commit()


# ---------------------------------------------------------------------------
# Scheduled Scans
# ---------------------------------------------------------------------------


def _get_schedule_or_404(db: Session, schedule_id: UUID, user: User) -> ScheduledScan:
    q = db.query(ScheduledScan).filter(ScheduledScan.id == schedule_id)
    if user.role != UserRole.SUPER_ADMIN:
        q = q.filter(ScheduledScan.organization_id == user.organization_id)
    sched = q.first()
    if not sched:
        raise HTTPException(status_code=404, detail="Scheduled scan not found")
    return sched


@router.get("/schedules", response_model=List[ScheduledScanOut])
def list_scheduled_scans(
    project_id: Optional[UUID] = None,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> List[ScheduledScanOut]:
    q = db.query(ScheduledScan)
    if current_user.role != UserRole.SUPER_ADMIN:
        q = q.filter(ScheduledScan.organization_id == current_user.organization_id)
    if project_id:
        q = q.filter(ScheduledScan.project_id == project_id)
    return q.order_by(ScheduledScan.created_at.desc()).all()


@router.post("/schedules", response_model=ScheduledScanOut, status_code=status.HTTP_201_CREATED)
def create_scheduled_scan(
    payload: ScheduledScanCreate,
    request: Request,
    current_user: User = Depends(require_roles(UserRole.ORG_ADMIN, UserRole.SECURITY_ENGINEER)),
    db: Session = Depends(get_db),
) -> ScheduledScanOut:
    project = get_project_or_404(db, payload.project_id, current_user)
    settings = get_settings()
    try:
        target_info = validate_target_url(
            payload.target_url,
            allow_local_override=settings.ALLOW_LOCAL_SCAN_TARGETS,
        )
    except SSRFBlockedError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    parts = payload.cron_expression.strip().split()
    if len(parts) != 5:
        raise HTTPException(status_code=400, detail="cron_expression must be a valid 5-field cron expression")

    sched = ScheduledScan(
        organization_id=project.organization_id,
        project_id=project.id,
        auth_profile_id=payload.auth_profile_id,
        policy_id=payload.policy_id,
        created_by=current_user.id,
        name=payload.name.strip(),
        target_url=target_info.normalized_url,
        environment=payload.environment,
        scan_profile=payload.scan_profile,
        cron_expression=payload.cron_expression.strip(),
        allow_active_scanning=payload.allow_active_scanning and payload.scan_profile != ScanProfile.PASSIVE,
        is_enabled=payload.is_enabled,
    )
    db.add(sched)
    record_audit_log(
        db,
        action="schedule.create",
        resource_type="scheduled_scan",
        user=current_user,
        details={"project_id": str(project.id), "target_url": sched.target_url, "cron": sched.cron_expression},
        ip_address=get_client_ip(request),
    )
    db.commit()
    db.refresh(sched)
    return sched


@router.patch("/schedules/{schedule_id}", response_model=ScheduledScanOut)
def update_scheduled_scan(
    schedule_id: UUID,
    payload: ScheduledScanUpdate,
    request: Request,
    current_user: User = Depends(require_roles(UserRole.ORG_ADMIN, UserRole.SECURITY_ENGINEER)),
    db: Session = Depends(get_db),
) -> ScheduledScanOut:
    sched = _get_schedule_or_404(db, schedule_id, current_user)
    if payload.name is not None:
        sched.name = payload.name.strip()
    if payload.cron_expression is not None:
        if len(payload.cron_expression.strip().split()) != 5:
            raise HTTPException(status_code=400, detail="cron_expression must be a valid 5-field cron expression")
        sched.cron_expression = payload.cron_expression.strip()
    if payload.is_enabled is not None:
        sched.is_enabled = payload.is_enabled
    if payload.allow_active_scanning is not None:
        sched.allow_active_scanning = payload.allow_active_scanning and sched.scan_profile != ScanProfile.PASSIVE
    if payload.policy_id is not None:
        sched.policy_id = payload.policy_id
    record_audit_log(
        db,
        action="schedule.update",
        resource_type="scheduled_scan",
        resource_id=str(sched.id),
        user=current_user,
        ip_address=get_client_ip(request),
    )
    db.commit()
    db.refresh(sched)
    return sched


@router.delete("/schedules/{schedule_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_scheduled_scan(
    schedule_id: UUID,
    request: Request,
    current_user: User = Depends(require_roles(UserRole.ORG_ADMIN, UserRole.SECURITY_ENGINEER)),
    db: Session = Depends(get_db),
) -> None:
    sched = _get_schedule_or_404(db, schedule_id, current_user)
    db.delete(sched)
    record_audit_log(
        db,
        action="schedule.delete",
        resource_type="scheduled_scan",
        resource_id=str(schedule_id),
        user=current_user,
        ip_address=get_client_ip(request),
    )
    db.commit()


@router.post("/schedules/{schedule_id}/trigger", response_model=ScanJobOut, status_code=status.HTTP_201_CREATED)
def trigger_scheduled_scan(
    schedule_id: UUID,
    background_tasks: BackgroundTasks,
    request: Request,
    current_user: User = Depends(require_roles(UserRole.ORG_ADMIN, UserRole.SECURITY_ENGINEER)),
    db: Session = Depends(get_db),
) -> ScanJobOut:
    sched = _get_schedule_or_404(db, schedule_id, current_user)
    project = get_project_or_404(db, sched.project_id, current_user)
    settings = get_settings()
    try:
        target_info = validate_target_url(
            sched.target_url,
            allow_local_override=settings.ALLOW_LOCAL_SCAN_TARGETS,
        )
    except SSRFBlockedError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    policy = db.query(ScanPolicy).filter(ScanPolicy.id == sched.policy_id).first() if sched.policy_id else None
    exclusions = list(DEFAULT_DESTRUCTIVE_EXCLUSIONS)
    if policy and policy.exclude_patterns:
        exclusions = list(dict.fromkeys(list(policy.exclude_patterns) + exclusions))

    approved_domains = [d.strip().lower() for d in (project.target_domains_csv or "").split(",") if d.strip()]
    if target_info.hostname not in approved_domains:
        approved_domains.append(target_info.hostname)

    config = ScanConfiguration(
        organization_id=project.organization_id,
        project_id=project.id,
        auth_profile_id=sched.auth_profile_id,
        target_url=target_info.normalized_url,
        environment=sched.environment,
        scan_profile=policy.scan_profile if policy else sched.scan_profile,
        approved_domains=approved_domains,
        exclude_patterns=exclusions,
        max_crawl_depth=policy.max_crawl_depth if policy else 3,
        max_pages=policy.max_pages if policy else 100,
        max_requests_per_second=policy.max_requests_per_second if policy else 5.0,
        allow_active_scanning=sched.allow_active_scanning,
        production_safeguard_confirmed=sched.environment == ProjectEnvironment.PRODUCTION,
        authorization_confirmed=True,
    )
    db.add(config)
    db.flush()

    scan = ScanJob(
        organization_id=project.organization_id,
        project_id=project.id,
        config_id=config.id,
        initiated_by=current_user.id,
        name=f"[Scheduled] {sched.name}",
        description=f"Triggered from schedule {sched.cron_expression}",
        target_url=target_info.normalized_url,
        scan_profile=config.scan_profile,
        status=ScanStatus.CREATED,
        current_stage="created",
        progress_percent=0,
    )
    db.add(scan)
    db.flush()
    for st in STAGE_SEQUENCE:
        db.add(ScanStage(scan_id=scan.id, stage_name=st, status="pending"))

    sched.last_run_at = datetime.now(timezone.utc)
    record_audit_log(
        db,
        action="schedule.trigger",
        resource_type="scan_job",
        resource_id=str(scan.id),
        user=current_user,
        details={"schedule_id": str(sched.id), "target_url": target_info.normalized_url},
        ip_address=get_client_ip(request),
    )
    db.commit()
    db.refresh(scan)
    _dispatch_scan(db, scan, background_tasks)
    return _serialize_scan(db, scan)


# ---------------------------------------------------------------------------
# Health Dashboard & CI/CD Integration Templates
# ---------------------------------------------------------------------------


@router.get("/integrations/health-dashboard")
def get_multi_scanner_health_dashboard(
    current_user: User = Depends(get_current_user),
) -> Dict[str, Any]:
    return get_scanner_health_summary()


@router.get("/integrations/github-actions-template")
def get_github_actions_template(
    project_id: UUID,
    api_base_url: str = Query(default="http://127.0.0.1:8000", max_length=512),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> Dict[str, str]:
    project = get_project_or_404(db, project_id, current_user)
    yaml_content = generate_github_actions_workflow(
        project_name=project.name,
        api_base_url=api_base_url.rstrip("/"),
        project_id=str(project.id),
    )
    return {"filename": ".github/workflows/securescan.yml", "yaml": yaml_content}


# ---------------------------------------------------------------------------
# Organization Data Retention & Alert Settings
# ---------------------------------------------------------------------------


@router.get("/settings/organization", response_model=OrganizationSettingsOut)
def get_organization_settings(
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> OrganizationSettingsOut:
    org = db.query(Organization).filter(Organization.id == current_user.organization_id).first()
    if not org:
        raise HTTPException(status_code=404, detail="Organization not found")
    return org


@router.patch("/settings/organization", response_model=OrganizationSettingsOut)
def update_organization_settings(
    payload: OrganizationSettingsUpdate,
    request: Request,
    current_user: User = Depends(require_roles(UserRole.ORG_ADMIN)),
    db: Session = Depends(get_db),
) -> OrganizationSettingsOut:
    org = db.query(Organization).filter(Organization.id == current_user.organization_id).first()
    if not org:
        raise HTTPException(status_code=404, detail="Organization not found")
    if payload.data_retention_days is not None:
        org.data_retention_days = payload.data_retention_days
    if payload.critical_alert_email is not None:
        org.critical_alert_email = payload.critical_alert_email.strip() or None
    if payload.critical_alert_webhook_url is not None:
        org.critical_alert_webhook_url = payload.critical_alert_webhook_url.strip() or None
    record_audit_log(
        db,
        action="organization.settings_update",
        resource_type="organization",
        resource_id=str(org.id),
        user=current_user,
        details={"data_retention_days": org.data_retention_days},
        ip_address=get_client_ip(request),
    )
    db.commit()
    db.refresh(org)
    return org


@router.post("/settings/retention/prune")
def run_organization_retention_prune(
    request: Request,
    current_user: User = Depends(require_roles(UserRole.ORG_ADMIN)),
    db: Session = Depends(get_db),
) -> Dict[str, int]:
    org = db.query(Organization).filter(Organization.id == current_user.organization_id).first()
    if not org:
        raise HTTPException(status_code=404, detail="Organization not found")
    result = apply_organization_retention(db, org)
    record_audit_log(
        db,
        action="organization.retention_prune",
        resource_type="organization",
        resource_id=str(org.id),
        user=current_user,
        details=result,
        ip_address=get_client_ip(request),
    )
    db.commit()
    return result
