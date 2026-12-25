import json
import secrets
from datetime import datetime, timezone
from typing import List, Optional
from urllib.parse import urlparse
from uuid import UUID

import httpx
from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from sqlalchemy import func
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.core.database import get_db
from app.models import (
    AuthenticationProfile,
    AuthorizedTarget,
    Project,
    ProjectMember,
    ScanJob,
    User,
    Vulnerability,
)
from app.models.enums import UserRole, ValidationStatus
from app.schemas.common import PaginatedResponse
from app.schemas.projects import (
    AuthProfileCreate,
    AuthProfileOut,
    AuthProfileRotateRequest,
    AuthorizedTargetCreate,
    AuthorizedTargetOut,
    ProjectCreate,
    ProjectMemberCreate,
    ProjectMemberOut,
    ProjectOut,
    ProjectUpdate,
)
from app.security.encryption import decrypt_json, encrypt_json
from app.security.rbac import get_client_ip, get_current_user, get_project_or_404, record_audit_log, require_roles
from app.security.ssrf import SSRFBlockedError, validate_target_url

router = APIRouter(prefix="/projects", tags=["Projects"])


def _serialize_project(db: Session, p: Project) -> ProjectOut:
    domains = [d.strip() for d in (p.target_domains_csv or "").split(",") if d.strip()]
    scan_count = db.query(func.count(ScanJob.id)).filter(ScanJob.project_id == p.id).scalar() or 0
    open_vulns = (
        db.query(func.count(Vulnerability.id))
        .filter(
            Vulnerability.project_id == p.id,
            Vulnerability.validation_status.notin_([ValidationStatus.FIXED, ValidationStatus.FALSE_POSITIVE]),
        )
        .scalar()
        or 0
    )
    return ProjectOut(
        id=p.id,
        organization_id=p.organization_id,
        owner_id=p.owner_id,
        owner_name=p.owner.full_name if p.owner else None,
        name=p.name,
        description=p.description,
        environment=p.environment,
        target_domains=domains,
        authorized_scope_summary=p.authorized_scope_summary,
        is_archived=p.is_archived,
        last_scan_at=p.last_scan_at,
        created_at=p.created_at,
        updated_at=p.updated_at,
        scan_count=int(scan_count),
        open_vulnerabilities_count=int(open_vulns),
    )


@router.get("", response_model=PaginatedResponse[ProjectOut])
def list_projects(
    include_archived: bool = False,
    search: Optional[str] = None,
    page: int = Query(1, ge=1),
    page_size: int = Query(20, ge=1, le=100),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> PaginatedResponse[ProjectOut]:
    query = db.query(Project)
    if current_user.role != UserRole.SUPER_ADMIN:
        query = query.filter(Project.organization_id == current_user.organization_id)
    if not include_archived:
        query = query.filter(Project.is_archived.is_(False))
    if search:
        query = query.filter(Project.name.ilike(f"%{search.strip()}%"))

    total = query.count()
    items = (
        query.order_by(Project.updated_at.desc())
        .offset((page - 1) * page_size)
        .limit(page_size)
        .all()
    )
    return PaginatedResponse(
        items=[_serialize_project(db, p) for p in items],
        total=total,
        page=page,
        page_size=page_size,
    )


@router.post("", response_model=ProjectOut, status_code=status.HTTP_201_CREATED)
def create_project(
    payload: ProjectCreate,
    request: Request,
    current_user: User = Depends(require_roles(UserRole.ORG_ADMIN, UserRole.SECURITY_ENGINEER)),
    db: Session = Depends(get_db),
) -> ProjectOut:
    project = Project(
        organization_id=current_user.organization_id,
        owner_id=current_user.id,
        name=payload.name.strip(),
        description=payload.description,
        environment=payload.environment,
        target_domains_csv=",".join(d.strip().lower() for d in payload.target_domains if d.strip()),
        authorized_scope_summary=payload.authorized_scope_summary,
        default_policy_json=json.dumps(payload.default_policy) if payload.default_policy else None,
    )
    db.add(project)
    db.flush()
    record_audit_log(
        db,
        action="project.create",
        resource_type="project",
        resource_id=str(project.id),
        user=current_user,
        ip_address=get_client_ip(request),
    )
    db.commit()
    db.refresh(project)
    return _serialize_project(db, project)


@router.get("/{project_id}", response_model=ProjectOut)
def get_project(
    project_id: UUID,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> ProjectOut:
    project = get_project_or_404(db, project_id, current_user)
    return _serialize_project(db, project)


@router.patch("/{project_id}", response_model=ProjectOut)
def update_project(
    project_id: UUID,
    payload: ProjectUpdate,
    request: Request,
    current_user: User = Depends(require_roles(UserRole.ORG_ADMIN, UserRole.SECURITY_ENGINEER)),
    db: Session = Depends(get_db),
) -> ProjectOut:
    project = get_project_or_404(
        db, project_id, current_user, write_roles=[UserRole.ORG_ADMIN, UserRole.SECURITY_ENGINEER]
    )
    if payload.name is not None:
        project.name = payload.name.strip()
    if payload.description is not None:
        project.description = payload.description
    if payload.environment is not None:
        project.environment = payload.environment
    if payload.target_domains is not None:
        project.target_domains_csv = ",".join(d.strip().lower() for d in payload.target_domains if d.strip())
    if payload.authorized_scope_summary is not None:
        project.authorized_scope_summary = payload.authorized_scope_summary
    if payload.default_policy is not None:
        project.default_policy_json = json.dumps(payload.default_policy)
    if payload.is_archived is not None:
        project.is_archived = payload.is_archived

    record_audit_log(
        db,
        action="project.update",
        resource_type="project",
        resource_id=str(project.id),
        user=current_user,
        ip_address=get_client_ip(request),
    )
    db.commit()
    db.refresh(project)
    return _serialize_project(db, project)


@router.delete("/{project_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_project(
    project_id: UUID,
    request: Request,
    current_user: User = Depends(require_roles(UserRole.ORG_ADMIN)),
    db: Session = Depends(get_db),
) -> None:
    project = get_project_or_404(db, project_id, current_user, write_roles=[UserRole.ORG_ADMIN])
    record_audit_log(
        db,
        action="project.delete",
        resource_type="project",
        resource_id=str(project.id),
        user=current_user,
        details={"project_name": project.name},
        ip_address=get_client_ip(request),
    )
    db.delete(project)
    db.commit()


# --- Authorized Targets & Domain Verification ---

@router.get("/{project_id}/targets", response_model=List[AuthorizedTargetOut])
def list_authorized_targets(
    project_id: UUID,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> List[AuthorizedTargetOut]:
    project = get_project_or_404(db, project_id, current_user)
    return (
        db.query(AuthorizedTarget)
        .filter(AuthorizedTarget.project_id == project.id)
        .order_by(AuthorizedTarget.created_at.desc())
        .all()
    )


@router.post("/{project_id}/targets", response_model=AuthorizedTargetOut, status_code=status.HTTP_201_CREATED)
def add_authorized_target(
    project_id: UUID,
    payload: AuthorizedTargetCreate,
    request: Request,
    current_user: User = Depends(require_roles(UserRole.ORG_ADMIN, UserRole.SECURITY_ENGINEER)),
    db: Session = Depends(get_db),
) -> AuthorizedTargetOut:
    settings = get_settings()
    project = get_project_or_404(db, project_id, current_user)
    try:
        info = validate_target_url(payload.base_url, allow_local_override=settings.ALLOW_LOCAL_SCAN_TARGETS)
    except SSRFBlockedError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc

    target = AuthorizedTarget(
        organization_id=project.organization_id,
        project_id=project.id,
        base_url=info.normalized_url,
        domain=info.hostname,
        environment=payload.environment,
        verification_token=f"securescan-verify={secrets.token_hex(16)}",
        domain_verified=info.is_local_target,  # Local allowlisted targets don't require public DNS verification
        authorization_confirmed=payload.authorization_confirmed,
        authorization_confirmed_by=current_user.id if payload.authorization_confirmed else None,
        authorization_confirmed_at=datetime.now(timezone.utc) if payload.authorization_confirmed else None,
        notes=payload.notes,
    )
    db.add(target)
    # Also ensure domain is registered in project's target_domains_csv
    existing_domains = {d.strip().lower() for d in (project.target_domains_csv or "").split(",") if d.strip()}
    existing_domains.add(info.hostname)
    project.target_domains_csv = ",".join(sorted(existing_domains))

    record_audit_log(
        db,
        action="target.authorize",
        resource_type="authorized_target",
        resource_id=str(project.id),
        user=current_user,
        details={"base_url": info.normalized_url, "authorization_confirmed": payload.authorization_confirmed},
        ip_address=get_client_ip(request),
    )
    db.commit()
    db.refresh(target)
    return target


@router.post("/{project_id}/targets/{target_id}/verify", response_model=AuthorizedTargetOut)
def verify_target_domain(
    project_id: UUID,
    target_id: UUID,
    current_user: User = Depends(require_roles(UserRole.ORG_ADMIN, UserRole.SECURITY_ENGINEER)),
    db: Session = Depends(get_db),
) -> AuthorizedTargetOut:
    """Verify domain control via /.well-known/securescan-verify.txt challenge."""
    settings = get_settings()
    project = get_project_or_404(db, project_id, current_user)
    target = (
        db.query(AuthorizedTarget)
        .filter(AuthorizedTarget.id == target_id, AuthorizedTarget.project_id == project.id)
        .first()
    )
    if not target:
        raise HTTPException(status_code=404, detail="Target not found")
    try:
        validate_target_url(target.base_url, allow_local_override=settings.ALLOW_LOCAL_SCAN_TARGETS)
        parsed = urlparse(target.base_url)
        verify_url = f"{parsed.scheme}://{parsed.netloc}/.well-known/securescan-verify.txt"
        with httpx.Client(timeout=6.0, follow_redirects=False) as client:
            resp = client.get(verify_url)
            if resp.status_code == 200 and target.verification_token in resp.text:
                target.domain_verified = True
                db.commit()
                db.refresh(target)
                return target
    except Exception:
        pass
    raise HTTPException(
        status_code=400,
        detail=f"Verification token '{target.verification_token}' not found at /.well-known/securescan-verify.txt",
    )


# --- Authentication Profiles (Encrypted at Rest, Never Returned Plaintext) ---

def _auth_profile_out(p: AuthenticationProfile) -> AuthProfileOut:
    return AuthProfileOut(
        id=p.id,
        project_id=p.project_id,
        name=p.name,
        auth_method=p.auth_method,
        login_url=p.login_url,
        username_selector=p.username_selector,
        password_selector=p.password_selector,
        submit_selector=p.submit_selector,
        success_indicator=p.success_indicator,
        logged_out_indicator=p.logged_out_indicator,
        post_login_url=p.post_login_url,
        has_credentials=bool(p.encrypted_credentials),
        created_at=p.created_at,
        updated_at=p.updated_at,
    )


@router.get("/{project_id}/auth-profiles", response_model=List[AuthProfileOut])
def list_auth_profiles(
    project_id: UUID,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> List[AuthProfileOut]:
    project = get_project_or_404(db, project_id, current_user)
    rows = (
        db.query(AuthenticationProfile)
        .filter(AuthenticationProfile.project_id == project.id)
        .order_by(AuthenticationProfile.created_at.desc())
        .all()
    )
    return [_auth_profile_out(r) for r in rows]


@router.post("/{project_id}/auth-profiles", response_model=AuthProfileOut, status_code=status.HTTP_201_CREATED)
def create_auth_profile(
    project_id: UUID,
    payload: AuthProfileCreate,
    current_user: User = Depends(require_roles(UserRole.ORG_ADMIN, UserRole.SECURITY_ENGINEER)),
    db: Session = Depends(get_db),
) -> AuthProfileOut:
    project = get_project_or_404(db, project_id, current_user)
    secret_bundle = {
        k: v
        for k, v in {
            "username": payload.username,
            "password": payload.password,
            "cookie_header": payload.cookie_header,
            "bearer_token": payload.bearer_token,
            "custom_headers": payload.custom_headers,
            "api_auth_payload": payload.api_auth_payload,
            "assisted_storage_state": payload.assisted_storage_state,
            "secondary_account_headers": payload.secondary_account_headers,
            "two_account_test_plan": payload.two_account_test_plan,
        }.items()
        if v is not None
    }
    encrypted = encrypt_json(secret_bundle) if secret_bundle else None
    profile = AuthenticationProfile(
        organization_id=project.organization_id,
        project_id=project.id,
        name=payload.name.strip(),
        auth_method=payload.auth_method,
        login_url=payload.login_url,
        username_selector=payload.username_selector,
        password_selector=payload.password_selector,
        submit_selector=payload.submit_selector,
        success_indicator=payload.success_indicator,
        logged_out_indicator=payload.logged_out_indicator,
        post_login_url=payload.post_login_url,
        encrypted_credentials=encrypted,
    )
    db.add(profile)
    db.commit()
    db.refresh(profile)
    return _auth_profile_out(profile)


@router.post("/{project_id}/auth-profiles/{profile_id}/rotate", response_model=AuthProfileOut)
def rotate_auth_profile_credentials(
    project_id: UUID,
    profile_id: UUID,
    payload: AuthProfileRotateRequest,
    request: Request,
    current_user: User = Depends(require_roles(UserRole.ORG_ADMIN, UserRole.SECURITY_ENGINEER)),
    db: Session = Depends(get_db),
) -> AuthProfileOut:
    project = get_project_or_404(db, project_id, current_user)
    profile = (
        db.query(AuthenticationProfile)
        .filter(AuthenticationProfile.id == profile_id, AuthenticationProfile.project_id == project.id)
        .first()
    )
    if not profile:
        raise HTTPException(status_code=404, detail="Authentication profile not found")

    bundle = decrypt_json(profile.encrypted_credentials) if profile.encrypted_credentials else {}
    updates = payload.model_dump(exclude_unset=True)
    rotated_keys: List[str] = []
    for k, val in updates.items():
        if val is not None:
            bundle[k] = val
            rotated_keys.append(k)
    profile.encrypted_credentials = encrypt_json(bundle) if bundle else None
    record_audit_log(
        db,
        action="auth_profile.rotate_credentials",
        resource_type="authentication_profile",
        resource_id=str(profile.id),
        user=current_user,
        details={"project_id": str(project.id), "rotated_fields": rotated_keys},
        ip_address=get_client_ip(request),
    )
    db.commit()
    db.refresh(profile)
    return _auth_profile_out(profile)


@router.get("/{project_id}/members", response_model=List[ProjectMemberOut])
def list_project_members(
    project_id: UUID,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> List[ProjectMemberOut]:
    project = get_project_or_404(db, project_id, current_user)
    rows = (
        db.query(ProjectMember, User)
        .join(User, ProjectMember.user_id == User.id)
        .filter(ProjectMember.project_id == project.id)
        .order_by(ProjectMember.created_at.asc())
        .all()
    )
    return [
        ProjectMemberOut(
            id=m.id,
            project_id=m.project_id,
            user_id=m.user_id,
            email=u.email,
            full_name=u.full_name,
            role=m.role,
            created_at=m.created_at,
        )
        for m, u in rows
    ]


@router.post("/{project_id}/members", response_model=ProjectMemberOut, status_code=status.HTTP_201_CREATED)
def upsert_project_member(
    project_id: UUID,
    payload: ProjectMemberCreate,
    request: Request,
    current_user: User = Depends(require_roles(UserRole.ORG_ADMIN, UserRole.SECURITY_ENGINEER)),
    db: Session = Depends(get_db),
) -> ProjectMemberOut:
    project = get_project_or_404(db, project_id, current_user)
    target_user = (
        db.query(User)
        .filter(User.id == payload.user_id, User.organization_id == project.organization_id)
        .first()
    )
    if not target_user:
        raise HTTPException(status_code=404, detail="User not found in organization")

    member = (
        db.query(ProjectMember)
        .filter(ProjectMember.project_id == project.id, ProjectMember.user_id == target_user.id)
        .first()
    )
    if member:
        member.role = payload.role
    else:
        member = ProjectMember(project_id=project.id, user_id=target_user.id, role=payload.role)
        db.add(member)
    record_audit_log(
        db,
        action="project.member_upsert",
        resource_type="project_member",
        resource_id=str(target_user.id),
        user=current_user,
        details={"project_id": str(project.id), "role": payload.role.value},
        ip_address=get_client_ip(request),
    )
    db.commit()
    db.refresh(member)
    return ProjectMemberOut(
        id=member.id,
        project_id=member.project_id,
        user_id=member.user_id,
        email=target_user.email,
        full_name=target_user.full_name,
        role=member.role,
        created_at=member.created_at,
    )


@router.delete("/{project_id}/members/{member_id}", status_code=status.HTTP_204_NO_CONTENT)
def remove_project_member(
    project_id: UUID,
    member_id: UUID,
    request: Request,
    current_user: User = Depends(require_roles(UserRole.ORG_ADMIN)),
    db: Session = Depends(get_db),
) -> None:
    project = get_project_or_404(db, project_id, current_user)
    member = (
        db.query(ProjectMember)
        .filter(ProjectMember.id == member_id, ProjectMember.project_id == project.id)
        .first()
    )
    if not member:
        raise HTTPException(status_code=404, detail="Project member not found")
    db.delete(member)
    record_audit_log(
        db,
        action="project.member_remove",
        resource_type="project_member",
        resource_id=str(member_id),
        user=current_user,
        details={"project_id": str(project.id)},
        ip_address=get_client_ip(request),
    )
    db.commit()
