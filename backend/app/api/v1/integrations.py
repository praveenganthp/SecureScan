from typing import Any, Dict, List
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Request, status
from sqlalchemy.orm import Session

from app.core.database import get_db
from app.models import AuditLog, Integration, User
from app.models.enums import UserRole
from app.scanners.zap.adapter import ZapScannerAdapter
from app.schemas.auth import UserCreateRequest, UserOut, UserUpdateRequest
from app.schemas.reports import IntegrationCreateRequest, IntegrationOut
from app.security.encryption import encrypt_secret
from app.security.passwords import hash_password
from app.security.rbac import get_client_ip, get_current_user, record_audit_log, require_roles

router = APIRouter(tags=["Integrations & Settings"])


@router.get("/integrations/zap/health")
def check_zap_health(current_user: User = Depends(get_current_user)) -> Dict[str, Any]:
    return ZapScannerAdapter().check_health()


@router.get("/integrations", response_model=List[IntegrationOut])
def list_integrations(
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> List[IntegrationOut]:
    q = db.query(Integration)
    if current_user.role != UserRole.SUPER_ADMIN:
        q = q.filter(Integration.organization_id == current_user.organization_id)
    rows = q.order_by(Integration.created_at.desc()).all()
    return [
        IntegrationOut(
            id=r.id,
            project_id=r.project_id,
            integration_type=r.integration_type,
            name=r.name,
            config_json=r.config_json or {},
            has_secret=bool(r.encrypted_secret),
            is_enabled=r.is_enabled,
            created_at=r.created_at,
        )
        for r in rows
    ]


@router.post("/integrations", response_model=IntegrationOut, status_code=status.HTTP_201_CREATED)
def create_integration(
    payload: IntegrationCreateRequest,
    request: Request,
    current_user: User = Depends(require_roles(UserRole.ORG_ADMIN, UserRole.SECURITY_ENGINEER)),
    db: Session = Depends(get_db),
) -> IntegrationOut:
    item = Integration(
        organization_id=current_user.organization_id,
        project_id=payload.project_id,
        integration_type=payload.integration_type.strip().lower(),
        name=payload.name.strip(),
        config_json=payload.config_json,
        encrypted_secret=encrypt_secret(payload.secret_value) if payload.secret_value else None,
        is_enabled=payload.is_enabled,
    )
    db.add(item)
    record_audit_log(
        db,
        action="integration.create",
        resource_type="integration",
        user=current_user,
        details={"type": item.integration_type, "name": item.name},
        ip_address=get_client_ip(request),
    )
    db.commit()
    db.refresh(item)
    return IntegrationOut(
        id=item.id,
        project_id=item.project_id,
        integration_type=item.integration_type,
        name=item.name,
        config_json=item.config_json or {},
        has_secret=bool(item.encrypted_secret),
        is_enabled=item.is_enabled,
        created_at=item.created_at,
    )


@router.delete("/integrations/{integration_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_integration(
    integration_id: UUID,
    current_user: User = Depends(require_roles(UserRole.ORG_ADMIN)),
    db: Session = Depends(get_db),
) -> None:
    q = db.query(Integration).filter(Integration.id == integration_id)
    if current_user.role != UserRole.SUPER_ADMIN:
        q = q.filter(Integration.organization_id == current_user.organization_id)
    item = q.first()
    if not item:
        raise HTTPException(status_code=404, detail="Integration not found")
    db.delete(item)
    db.commit()


@router.get("/settings/users", response_model=List[UserOut])
def list_org_users(
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> List[UserOut]:
    from app.api.v1.auth import _user_to_out

    q = db.query(User)
    if current_user.role != UserRole.SUPER_ADMIN:
        q = q.filter(User.organization_id == current_user.organization_id)
    return [_user_to_out(u) for u in q.order_by(User.created_at.asc()).all()]


@router.post("/settings/users", response_model=UserOut, status_code=status.HTTP_201_CREATED)
def create_org_user(
    payload: UserCreateRequest,
    request: Request,
    current_user: User = Depends(require_roles(UserRole.ORG_ADMIN)),
    db: Session = Depends(get_db),
) -> UserOut:
    from app.api.v1.auth import _user_to_out

    if db.query(User).filter(User.email == payload.email.lower()).first():
        raise HTTPException(status_code=409, detail="Email is already registered")
    if payload.role == UserRole.SUPER_ADMIN and current_user.role != UserRole.SUPER_ADMIN:
        raise HTTPException(status_code=403, detail="Only Super Admin can assign Super Admin role")

    new_user = User(
        organization_id=current_user.organization_id,
        email=payload.email.lower(),
        full_name=payload.full_name.strip(),
        password_hash=hash_password(payload.password),
        role=payload.role,
        timezone=payload.timezone,
    )
    db.add(new_user)
    db.flush()
    record_audit_log(
        db,
        action="user.create",
        resource_type="user",
        resource_id=str(new_user.id),
        user=current_user,
        details={"role": new_user.role.value},
        ip_address=get_client_ip(request),
    )
    db.commit()
    db.refresh(new_user)
    return _user_to_out(new_user)


@router.patch("/settings/users/{user_id}", response_model=UserOut)
def update_org_user(
    user_id: UUID,
    payload: UserUpdateRequest,
    current_user: User = Depends(require_roles(UserRole.ORG_ADMIN)),
    db: Session = Depends(get_db),
) -> UserOut:
    from app.api.v1.auth import _user_to_out

    q = db.query(User).filter(User.id == user_id)
    if current_user.role != UserRole.SUPER_ADMIN:
        q = q.filter(User.organization_id == current_user.organization_id)
    user = q.first()
    if not user:
        raise HTTPException(status_code=404, detail="User not found")
    if payload.full_name is not None:
        user.full_name = payload.full_name.strip()
    if payload.role is not None:
        if payload.role == UserRole.SUPER_ADMIN and current_user.role != UserRole.SUPER_ADMIN:
            raise HTTPException(status_code=403, detail="Only Super Admin can assign Super Admin role")
        user.role = payload.role
    if payload.timezone is not None:
        user.timezone = payload.timezone
    if payload.is_active is not None:
        user.is_active = payload.is_active
    db.commit()
    db.refresh(user)
    return _user_to_out(user)


@router.patch("/settings/me/preferences", response_model=UserOut)
def update_my_preferences(
    timezone: str,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> UserOut:
    from app.api.v1.auth import _user_to_out

    current_user.timezone = timezone.strip()[:64] or "UTC"
    db.commit()
    db.refresh(current_user)
    return _user_to_out(current_user)


@router.get("/settings/audit-logs")
def list_audit_logs(
    limit: int = 50,
    current_user: User = Depends(require_roles(UserRole.ORG_ADMIN, UserRole.SECURITY_ENGINEER, UserRole.AUDITOR)),
    db: Session = Depends(get_db),
) -> List[Dict[str, Any]]:
    q = db.query(AuditLog)
    if current_user.role != UserRole.SUPER_ADMIN:
        q = q.filter(AuditLog.organization_id == current_user.organization_id)
    rows = q.order_by(AuditLog.created_at.desc()).limit(min(limit, 200)).all()
    return [
        {
            "id": str(r.id),
            "action": r.action,
            "resource_type": r.resource_type,
            "resource_id": r.resource_id,
            "user_id": str(r.user_id) if r.user_id else None,
            "details": r.details,
            "ip_address": r.ip_address,
            "created_at": r.created_at.isoformat(),
        }
        for r in rows
    ]
