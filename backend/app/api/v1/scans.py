import asyncio
import json
from datetime import datetime, timezone
from typing import Any, AsyncGenerator, Dict, List, Optional
from uuid import UUID

import httpx
import redis
from fastapi import APIRouter, BackgroundTasks, Depends, HTTPException, Query, Request, Response, status
from sqlalchemy import func
from sqlalchemy.orm import Session
from sse_starlette.sse import EventSourceResponse

from app.core.config import get_settings
from app.core.database import get_db
from app.models import (
    AuthenticationProfile,
    DiscoveredAsset,
    DiscoveredEndpoint,
    DiscoveredPage,
    Project,
    ScanConfiguration,
    ScanJob,
    ScanLog,
    ScanStage,
    StandardCoverageRecord,
    User,
    Vulnerability,
)
from app.models.enums import (
    AuthMethod,
    ProjectEnvironment,
    ScanProfile,
    ScanStatus,
    Severity,
    UserRole,
)
from app.schemas.common import PaginatedResponse
from app.schemas.findings import ScanComparisonResponse, VulnerabilityOut
from app.schemas.scans import (
    DiscoveredAssetOut,
    DiscoveredEndpointOut,
    DiscoveredPageOut,
    ScanCreateRequest,
    ScanJobOut,
    ScanLogOut,
    ScanProgressOut,
    ScanStageOut,
    StandardCoverageOut,
    TargetValidationRequest,
    TargetValidationResponse,
)
from app.scanners.interfaces.base import ScanContextData
from app.scanners.zap.adapter import ZapScannerAdapter
from app.security.encryption import encrypt_json
from app.security.rbac import get_client_ip, get_current_user, get_project_or_404, record_audit_log, require_roles
from app.security.scope import DEFAULT_DESTRUCTIVE_EXCLUSIONS
from app.security.ssrf import SSRFBlockedError, validate_redirect_destination, validate_target_url
from app.services.retest_service import compare_project_scans
from app.workers.scan_tasks import STAGE_SEQUENCE, execute_scan_job, run_scan_task

router = APIRouter(prefix="/scans", tags=["Scans"])


def _serialize_scan(db: Session, scan: ScanJob) -> ScanJobOut:
    project = db.query(Project.name).filter(Project.id == scan.project_id).first()
    counts = {s.value: 0 for s in Severity}
    rows = (
        db.query(Vulnerability.severity, func.count(Vulnerability.id))
        .filter(Vulnerability.last_scan_id == scan.id)
        .group_by(Vulnerability.severity)
        .all()
    )
    for sev, cnt in rows:
        counts[sev.value] = int(cnt)
    return ScanJobOut(
        id=scan.id,
        organization_id=scan.organization_id,
        project_id=scan.project_id,
        project_name=project[0] if project else None,
        name=scan.name,
        description=scan.description,
        target_url=scan.target_url,
        scan_profile=scan.scan_profile,
        status=scan.status,
        current_stage=scan.current_stage,
        current_scanner=scan.current_scanner,
        current_url=scan.current_url,
        progress_percent=scan.progress_percent,
        cancellation_requested=scan.cancellation_requested,
        pages_discovered=scan.pages_discovered,
        pages_queued=scan.pages_queued,
        pages_visited=scan.pages_visited,
        pages_crawled=scan.pages_crawled,
        pages_tested=scan.pages_tested,
        pages_failed=scan.pages_failed,
        pages_skipped=scan.pages_skipped,
        endpoints_discovered=scan.endpoints_discovered,
        endpoints_tested=scan.endpoints_tested,
        forms_discovered=scan.forms_discovered,
        inputs_discovered=scan.inputs_discovered,
        passive_alerts_count=scan.passive_alerts_count,
        active_findings_count=scan.active_findings_count,
        risk_score=scan.risk_score,
        discovery_coverage_json=scan.discovery_coverage_json or {},
        tool_versions=scan.tool_versions or {},
        limitations=scan.limitations or [],
        auth_verified=scan.auth_verified,
        error_message=scan.error_message,
        started_at=scan.started_at,
        completed_at=scan.completed_at,
        created_at=scan.created_at,
        findings_summary=counts,
    )


@router.post("/validate-target", response_model=TargetValidationResponse)
def prevalidate_target(
    payload: TargetValidationRequest,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> TargetValidationResponse:
    settings = get_settings()
    allowed_domains: Optional[List[str]] = None
    warnings: List[str] = []

    if payload.project_id:
        project = get_project_or_404(db, payload.project_id, current_user)
        domains = [d.strip().lower() for d in (project.target_domains_csv or "").split(",") if d.strip()]
        if domains:
            allowed_domains = domains

    try:
        info = validate_target_url(
            payload.target_url,
            allow_local_override=settings.ALLOW_LOCAL_SCAN_TARGETS,
            allowed_domains=allowed_domains,
        )
    except SSRFBlockedError as exc:
        return TargetValidationResponse(valid=False, errors=[str(exc)])

    if payload.environment == ProjectEnvironment.PRODUCTION:
        warnings.append("Production target selected: explicit production safeguard confirmation and conservative rate limits are required.")
    if info.is_local_target:
        warnings.append("Local/self-hosted target matched ALLOW_LOCAL_SCAN_TARGETS allowlist.")

    reachable: Optional[bool] = None
    http_status: Optional[int] = None
    redirect_dest: Optional[str] = None
    try:
        with httpx.Client(timeout=5.0, follow_redirects=False, trust_env=not info.is_local_target) as client:
            resp = client.head(info.normalized_url)
            if resp.status_code == 405:
                resp = client.get(info.normalized_url)
            reachable = True
            http_status = resp.status_code
            if resp.is_redirect and resp.headers.get("location"):
                try:
                    red = validate_redirect_destination(
                        info.normalized_url,
                        resp.headers["location"],
                        allowed_domains=[info.hostname],
                        allow_local_override=settings.ALLOW_LOCAL_SCAN_TARGETS,
                    )
                    redirect_dest = red.normalized_url
                except SSRFBlockedError as exc:
                    warnings.append(f"Target redirects outside safe scope: {exc}")
    except Exception as exc:
        reachable = False
        warnings.append(f"Initial HTTP reachability probe failed: {exc}")

    return TargetValidationResponse(
        valid=True,
        normalized_url=info.normalized_url,
        scheme=info.scheme,
        hostname=info.hostname,
        port=info.port,
        resolved_ips=info.resolved_ips,
        is_local_target=info.is_local_target,
        redirect_destination=redirect_dest,
        reachable=reachable,
        http_status=http_status,
        warnings=warnings,
    )


@router.post("", response_model=ScanJobOut, status_code=status.HTTP_201_CREATED)
def create_scan(
    payload: ScanCreateRequest,
    request: Request,
    background_tasks: BackgroundTasks,
    current_user: User = Depends(require_roles(UserRole.ORG_ADMIN, UserRole.SECURITY_ENGINEER)),
    db: Session = Depends(get_db),
) -> ScanJobOut:
    settings = get_settings()
    project = get_project_or_404(db, payload.project_id, current_user)

    if not payload.authorization_confirmed:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Explicit authorization confirmation is required before creating a scan.",
        )

    if payload.environment == ProjectEnvironment.PRODUCTION and not payload.production_safeguard_confirmed:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Production scans require explicit production safeguard confirmation.",
        )

    try:
        target_info = validate_target_url(
            payload.target_url,
            allow_local_override=settings.ALLOW_LOCAL_SCAN_TARGETS,
        )
    except SSRFBlockedError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc

    auth_profile_id = payload.auth_profile_id
    if not auth_profile_id and payload.inline_auth and payload.inline_auth.get("auth_method", "none") != "none":
        ia = payload.inline_auth
        secret_bundle = {
            k: ia[k]
            for k in (
                "username",
                "password",
                "cookie_header",
                "bearer_token",
                "custom_headers",
                "api_auth_payload",
                "assisted_storage_state",
                "secondary_account_headers",
                "two_account_test_plan",
            )
            if ia.get(k)
        }
        profile = AuthenticationProfile(
            organization_id=project.organization_id,
            project_id=project.id,
            name=f"{payload.name.strip()} Auth",
            auth_method=AuthMethod(ia.get("auth_method", "none")),
            login_url=ia.get("login_url"),
            username_selector=ia.get("username_selector"),
            password_selector=ia.get("password_selector"),
            submit_selector=ia.get("submit_selector"),
            success_indicator=ia.get("success_indicator"),
            logged_out_indicator=ia.get("logged_out_indicator"),
            post_login_url=ia.get("post_login_url"),
            encrypted_credentials=encrypt_json(secret_bundle) if secret_bundle else None,
        )
        db.add(profile)
        db.flush()
        auth_profile_id = profile.id

    approved_domains = list(dict.fromkeys([d.strip().lower() for d in payload.approved_domains if d.strip()] or [target_info.hostname]))
    exclusions = list(dict.fromkeys(list(payload.exclude_patterns) + DEFAULT_DESTRUCTIVE_EXCLUSIONS))

    # Active testing is never silently enabled for passive profiles
    allow_active = payload.allow_active_scanning and payload.scan_profile != ScanProfile.PASSIVE

    config = ScanConfiguration(
        organization_id=project.organization_id,
        project_id=project.id,
        auth_profile_id=auth_profile_id,
        target_url=target_info.normalized_url,
        environment=payload.environment,
        scan_profile=payload.scan_profile,
        approved_domains=approved_domains,
        include_patterns=payload.include_patterns,
        exclude_patterns=exclusions,
        approved_api_paths=payload.approved_api_paths,
        openapi_spec_url=payload.openapi_spec_url,
        openapi_spec_content=payload.openapi_spec_content,
        max_crawl_depth=payload.max_crawl_depth,
        max_pages=payload.max_pages,
        max_requests_per_second=payload.max_requests_per_second,
        scan_duration_limit_seconds=payload.scan_duration_limit_seconds,
        allow_active_scanning=allow_active,
        production_safeguard_confirmed=payload.production_safeguard_confirmed,
        authorization_confirmed=payload.authorization_confirmed,
        custom_policies=payload.custom_policies,
    )
    db.add(config)
    db.flush()

    scan = ScanJob(
        organization_id=project.organization_id,
        project_id=project.id,
        config_id=config.id,
        initiated_by=current_user.id,
        name=payload.name.strip(),
        description=payload.description,
        target_url=target_info.normalized_url,
        scan_profile=payload.scan_profile,
        status=ScanStatus.CREATED,
        current_stage="created",
        progress_percent=0,
    )
    db.add(scan)
    db.flush()

    for st in STAGE_SEQUENCE:
        db.add(ScanStage(scan_id=scan.id, stage_name=st, status="pending"))

    record_audit_log(
        db,
        action="scan.create",
        resource_type="scan_job",
        resource_id=str(scan.id),
        user=current_user,
        details={"target_url": target_info.normalized_url, "profile": payload.scan_profile.value},
        ip_address=get_client_ip(request),
    )
    db.commit()
    db.refresh(scan)

    if payload.auto_start:
        _dispatch_scan(db, scan, background_tasks)

    return _serialize_scan(db, scan)


def _dispatch_scan(db: Session, scan: ScanJob, background_tasks: BackgroundTasks) -> None:
    try:
        # Check if an active Celery worker is listening; otherwise run via FastAPI BackgroundTasks
        # so single-process dev deployments still execute the real scanner pipeline cleanly.
        from app.workers.scan_tasks import celery_app

        insp = celery_app.control.inspect(timeout=0.5)
        active_workers = insp.ping() if insp else None
        if active_workers:
            async_res = run_scan_task.delay(str(scan.id))
            scan.celery_task_id = async_res.id
            db.commit()
            return
    except Exception:
        pass
    background_tasks.add_task(execute_scan_job, str(scan.id))


@router.get("", response_model=PaginatedResponse[ScanJobOut])
def list_scans(
    project_id: Optional[UUID] = None,
    status_filter: Optional[ScanStatus] = Query(None, alias="status"),
    page: int = Query(1, ge=1),
    page_size: int = Query(20, ge=1, le=100),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> PaginatedResponse[ScanJobOut]:
    query = db.query(ScanJob)
    if current_user.role != UserRole.SUPER_ADMIN:
        query = query.filter(ScanJob.organization_id == current_user.organization_id)
    if project_id:
        query = query.filter(ScanJob.project_id == project_id)
    if status_filter:
        query = query.filter(ScanJob.status == status_filter)

    total = query.count()
    rows = (
        query.order_by(ScanJob.created_at.desc())
        .offset((page - 1) * page_size)
        .limit(page_size)
        .all()
    )
    return PaginatedResponse(
        items=[_serialize_scan(db, s) for s in rows],
        total=total,
        page=page,
        page_size=page_size,
    )


@router.get("/compare", response_model=ScanComparisonResponse)
def compare_scans(
    baseline_scan_id: UUID,
    current_scan_id: UUID,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> ScanComparisonResponse:
    from app.api.v1.findings import _serialize_vuln

    base_scan = db.query(ScanJob).filter(ScanJob.id == baseline_scan_id).first()
    curr_scan = db.query(ScanJob).filter(ScanJob.id == current_scan_id).first()
    if not base_scan or not curr_scan:
        raise HTTPException(status_code=404, detail="One or both scans not found")
    if current_user.role != UserRole.SUPER_ADMIN and (
        base_scan.organization_id != current_user.organization_id
        or curr_scan.organization_id != current_user.organization_id
    ):
        raise HTTPException(status_code=403, detail="Cross-organization access denied")

    diff = compare_project_scans(db, baseline_scan=base_scan, current_scan=curr_scan)
    return ScanComparisonResponse(
        baseline_scan_id=diff["baseline_scan_id"],
        current_scan_id=diff["current_scan_id"],
        baseline_risk_score=diff["baseline_risk_score"],
        current_risk_score=diff["current_risk_score"],
        risk_score_delta=diff["risk_score_delta"],
        fixed_findings=[_serialize_vuln(db, v) for v in diff["fixed_findings"]],
        still_open_findings=[_serialize_vuln(db, v) for v in diff["still_open_findings"]],
        reopened_findings=[_serialize_vuln(db, v) for v in diff["reopened_findings"]],
        newly_discovered_findings=[_serialize_vuln(db, v) for v in diff["newly_discovered_findings"]],
    )


def _get_scan_or_404(db: Session, scan_id: UUID, user: User) -> ScanJob:
    q = db.query(ScanJob).filter(ScanJob.id == scan_id)
    if user.role != UserRole.SUPER_ADMIN:
        q = q.filter(ScanJob.organization_id == user.organization_id)
    scan = q.first()
    if not scan:
        raise HTTPException(status_code=404, detail="Scan job not found")
    return scan


@router.get("/{scan_id}", response_model=ScanJobOut)
def get_scan(
    scan_id: UUID,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> ScanJobOut:
    scan = _get_scan_or_404(db, scan_id, current_user)
    return _serialize_scan(db, scan)


@router.post("/{scan_id}/start", response_model=ScanJobOut)
def start_scan(
    scan_id: UUID,
    request: Request,
    background_tasks: BackgroundTasks,
    current_user: User = Depends(require_roles(UserRole.ORG_ADMIN, UserRole.SECURITY_ENGINEER)),
    db: Session = Depends(get_db),
) -> ScanJobOut:
    scan = _get_scan_or_404(db, scan_id, current_user)
    if scan.status != ScanStatus.CREATED:
        raise HTTPException(status_code=400, detail=f"Scan cannot be started from state '{scan.status.value}'")
    scan.status = ScanStatus.VALIDATING_TARGET
    scan.current_stage = "validating_target"
    record_audit_log(
        db,
        action="scan.start",
        resource_type="scan_job",
        resource_id=str(scan.id),
        user=current_user,
        ip_address=get_client_ip(request),
    )
    db.commit()
    _dispatch_scan(db, scan, background_tasks)
    db.refresh(scan)
    return _serialize_scan(db, scan)


@router.post("/{scan_id}/cancel", response_model=ScanJobOut)
def cancel_scan(
    scan_id: UUID,
    request: Request,
    current_user: User = Depends(require_roles(UserRole.ORG_ADMIN, UserRole.SECURITY_ENGINEER)),
    db: Session = Depends(get_db),
) -> ScanJobOut:
    settings = get_settings()
    scan = _get_scan_or_404(db, scan_id, current_user)
    if scan.status in (ScanStatus.COMPLETED, ScanStatus.FAILED, ScanStatus.CANCELLED):
        return _serialize_scan(db, scan)

    scan.cancellation_requested = True
    if scan.status == ScanStatus.CREATED:
        scan.status = ScanStatus.CANCELLED
        scan.current_stage = "cancelled"
        scan.completed_at = datetime.now(timezone.utc)
    db.commit()

    try:
        r = redis.Redis.from_url(settings.REDIS_URL, decode_responses=True)
        r.setex(f"securescan:cancel:{scan.id}", 3600, "1")
        r.close()
    except Exception:
        pass

    record_audit_log(
        db,
        action="scan.cancel",
        resource_type="scan_job",
        resource_id=str(scan.id),
        user=current_user,
        ip_address=get_client_ip(request),
    )
    db.commit()
    db.refresh(scan)
    return _serialize_scan(db, scan)


@router.get("/{scan_id}/progress", response_model=ScanProgressOut)
def get_scan_progress(
    scan_id: UUID,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> ScanProgressOut:
    scan = _get_scan_or_404(db, scan_id, current_user)
    stages = db.query(ScanStage).filter(ScanStage.scan_id == scan.id).all()
    logs = (
        db.query(ScanLog)
        .filter(ScanLog.scan_id == scan.id)
        .order_by(ScanLog.created_at.desc())
        .limit(50)
        .all()
    )
    elapsed = 0
    if scan.started_at:
        end_ts = scan.completed_at or datetime.now(timezone.utc)
        elapsed = max(0, int((end_ts - scan.started_at).total_seconds()))

    return ScanProgressOut(
        scan_id=scan.id,
        status=scan.status,
        current_stage=scan.current_stage,
        current_scanner=scan.current_scanner,
        current_url=scan.current_url,
        progress_percent=scan.progress_percent,
        pages_discovered=scan.pages_discovered,
        pages_queued=scan.pages_queued,
        pages_visited=scan.pages_visited,
        pages_crawled=scan.pages_crawled,
        pages_tested=scan.pages_tested,
        pages_failed=scan.pages_failed,
        pages_skipped=scan.pages_skipped,
        endpoints_discovered=scan.endpoints_discovered,
        endpoints_tested=scan.endpoints_tested,
        passive_alerts_count=scan.passive_alerts_count,
        active_findings_count=scan.active_findings_count,
        elapsed_seconds=elapsed,
        discovery_coverage_json=scan.discovery_coverage_json or {},
        stages=stages,
        recent_logs=list(reversed(logs)),
        limitations=scan.limitations or [],
        error_message=scan.error_message,
    )


@router.get("/{scan_id}/events")
async def stream_scan_events(
    scan_id: UUID,
    request: Request,
    token: Optional[str] = None,
    db: Session = Depends(get_db),
) -> EventSourceResponse:
    """Server-Sent Events stream for real-time scan progress and sanitized log lines."""
    from app.security.tokens import decode_access_token

    auth_hdr = request.headers.get("authorization", "")
    raw_token = token or (auth_hdr[7:] if auth_hdr.lower().startswith("bearer ") else "")
    if not raw_token:
        raise HTTPException(status_code=401, detail="Authentication token required for SSE stream")
    try:
        payload = decode_access_token(raw_token)
        user_id = UUID(payload["sub"])
    except Exception:
        raise HTTPException(status_code=401, detail="Invalid token")

    user = db.query(User).filter(User.id == user_id, User.is_active.is_(True)).first()
    if not user:
        raise HTTPException(status_code=401, detail="User not found")
    scan = _get_scan_or_404(db, scan_id, user)
    settings = get_settings()

    async def event_generator() -> AsyncGenerator[dict, None]:
        # Emit initial snapshot immediately
        yield {
            "event": "progress",
            "data": json.dumps(
                {
                    "type": "progress",
                    "scan_id": str(scan.id),
                    "status": scan.status.value,
                    "current_stage": scan.current_stage,
                    "progress_percent": scan.progress_percent,
                    "pages_discovered": scan.pages_discovered,
                    "pages_crawled": scan.pages_crawled,
                    "endpoints_discovered": scan.endpoints_discovered,
                    "endpoints_tested": scan.endpoints_tested,
                }
            ),
        }

        if scan.status in (ScanStatus.COMPLETED, ScanStatus.FAILED, ScanStatus.CANCELLED):
            return

        r = redis.asyncio.Redis.from_url(settings.REDIS_URL, decode_responses=True)
        pubsub = r.pubsub()
        await pubsub.subscribe(f"securescan:scan:{scan.id}")
        try:
            while True:
                if await request.is_disconnected():
                    break
                msg = await pubsub.get_message(ignore_subscribe_messages=True, timeout=1.0)
                if msg and msg.get("data"):
                    data_str = str(msg["data"])
                    parsed = json.loads(data_str)
                    yield {"event": parsed.get("type", "progress"), "data": data_str}
                    if parsed.get("type") in ("completed", "failed", "cancelled"):
                        break
                await asyncio.sleep(0.1)
        finally:
            await pubsub.unsubscribe(f"securescan:scan:{scan.id}")
            await pubsub.close()
            await r.close()

    return EventSourceResponse(event_generator())


@router.get("/{scan_id}/pages", response_model=PaginatedResponse[DiscoveredPageOut])
def get_discovered_pages(
    scan_id: UUID,
    crawl_status: Optional[str] = None,
    page: int = Query(1, ge=1),
    page_size: int = Query(50, ge=1, le=200),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> PaginatedResponse[DiscoveredPageOut]:
    scan = _get_scan_or_404(db, scan_id, current_user)
    q = db.query(DiscoveredPage).filter(DiscoveredPage.scan_id == scan.id)
    if crawl_status:
        q = q.filter(DiscoveredPage.crawl_status == crawl_status)
    total = q.count()
    items = q.order_by(DiscoveredPage.discovered_at.asc()).offset((page - 1) * page_size).limit(page_size).all()
    return PaginatedResponse(items=items, total=total, page=page, page_size=page_size)


@router.get("/{scan_id}/endpoints", response_model=PaginatedResponse[DiscoveredEndpointOut])
def get_discovered_endpoints(
    scan_id: UUID,
    page: int = Query(1, ge=1),
    page_size: int = Query(50, ge=1, le=200),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> PaginatedResponse[DiscoveredEndpointOut]:
    scan = _get_scan_or_404(db, scan_id, current_user)
    q = db.query(DiscoveredEndpoint).filter(DiscoveredEndpoint.scan_id == scan.id)
    total = q.count()
    items = q.order_by(DiscoveredEndpoint.discovered_at.asc()).offset((page - 1) * page_size).limit(page_size).all()
    return PaginatedResponse(items=items, total=total, page=page, page_size=page_size)


@router.get("/{scan_id}/assets", response_model=PaginatedResponse[DiscoveredAssetOut])
def get_discovered_assets(
    scan_id: UUID,
    page: int = Query(1, ge=1),
    page_size: int = Query(50, ge=1, le=200),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> PaginatedResponse[DiscoveredAssetOut]:
    scan = _get_scan_or_404(db, scan_id, current_user)
    q = db.query(DiscoveredAsset).filter(DiscoveredAsset.scan_id == scan.id)
    total = q.count()
    items = q.order_by(DiscoveredAsset.discovered_at.asc()).offset((page - 1) * page_size).limit(page_size).all()
    return PaginatedResponse(items=items, total=total, page=page, page_size=page_size)


@router.get("/{scan_id}/standards", response_model=List[StandardCoverageOut])
def get_scan_standards_coverage(
    scan_id: UUID,
    standard_name: Optional[str] = None,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> List[StandardCoverageOut]:
    scan = _get_scan_or_404(db, scan_id, current_user)
    q = db.query(StandardCoverageRecord).filter(StandardCoverageRecord.scan_id == scan.id)
    if standard_name:
        q = q.filter(StandardCoverageRecord.standard_name == standard_name)
    return q.order_by(StandardCoverageRecord.standard_name.asc(), StandardCoverageRecord.requirement_id.asc()).all()


@router.get("/{scan_id}/zap-plan")
def get_scan_zap_automation_plan(
    scan_id: UUID,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> Response:
    scan = _get_scan_or_404(db, scan_id, current_user)
    config = db.query(ScanConfiguration).filter(ScanConfiguration.id == scan.config_id).first()
    if not config:
        raise HTTPException(status_code=404, detail="Scan configuration not found")
    ctx = ScanContextData(
        scan_id=str(scan.id),
        target_url=scan.target_url,
        approved_domains=list(config.approved_domains or []),
        include_patterns=list(config.include_patterns or []),
        exclude_patterns=list(config.exclude_patterns or []),
        approved_api_paths=list(config.approved_api_paths or []),
        max_crawl_depth=config.max_crawl_depth,
        max_pages=config.max_pages,
        rate_limit_rps=config.max_requests_per_second,
        duration_limit_seconds=config.scan_duration_limit_seconds,
        allow_active_scanning=config.allow_active_scanning,
        scan_profile=config.scan_profile.value,
        allow_local_targets=get_settings().ALLOW_LOCAL_SCAN_TARGETS,
    )
    yaml_text = ZapScannerAdapter().build_automation_plan(ctx)
    return Response(
        content=yaml_text,
        media_type="application/x-yaml",
        headers={"Content-Disposition": f'attachment; filename="zap-plan-{str(scan.id)[:8]}.yaml"'},
    )
