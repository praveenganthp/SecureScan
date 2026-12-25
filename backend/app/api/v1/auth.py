import re
from datetime import datetime, timedelta, timezone
from typing import Dict

from fastapi import APIRouter, Depends, HTTPException, Request, status
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.core.database import get_db
from app.models import Organization, RefreshTokenSession, User
from app.models.enums import UserRole
from app.schemas.auth import (
    BootstrapSetupRequest,
    LoginRequest,
    RefreshRequest,
    TokenResponse,
    UserOut,
)
from app.security.passwords import hash_password, verify_password
from app.security.rbac import get_client_ip, get_current_user, record_audit_log
from app.security.tokens import (
    create_access_token,
    generate_refresh_token,
    hash_refresh_token,
)

router = APIRouter(prefix="/auth", tags=["Authentication"])


def _user_to_out(user: User) -> UserOut:
    return UserOut(
        id=user.id,
        organization_id=user.organization_id,
        organization_name=user.organization.name if user.organization else "Organization",
        email=user.email,
        full_name=user.full_name,
        role=user.role,
        timezone=user.timezone,
        is_active=user.is_active,
        last_login_at=user.last_login_at,
        created_at=user.created_at,
    )


@router.get("/bootstrap-status")
def bootstrap_status(db: Session = Depends(get_db)) -> Dict[str, bool]:
    has_users = db.query(User.id).first() is not None
    return {"initialized": has_users}


@router.post("/setup", response_model=UserOut, status_code=status.HTTP_201_CREATED)
def bootstrap_initial_admin(
    payload: BootstrapSetupRequest,
    request: Request,
    db: Session = Depends(get_db),
) -> UserOut:
    """One-time initial organization and Super Admin setup when the database has no users."""
    if db.query(User.id).first() is not None:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Platform is already initialized. Please sign in with an administrator account.",
        )
    slug = re.sub(r"[^a-z0-9]+", "-", payload.organization_name.lower()).strip("-") or "default-org"
    org = Organization(name=payload.organization_name.strip(), slug=slug)
    db.add(org)
    db.flush()

    admin = User(
        organization_id=org.id,
        email=payload.email.lower(),
        full_name=payload.full_name.strip(),
        password_hash=hash_password(payload.password),
        role=UserRole.SUPER_ADMIN,
        timezone="UTC",
    )
    db.add(admin)
    db.flush()
    record_audit_log(
        db,
        action="platform.bootstrap",
        resource_type="organization",
        resource_id=str(org.id),
        user=admin,
        organization_id=org.id,
        ip_address=get_client_ip(request),
    )
    db.commit()
    db.refresh(admin)
    return _user_to_out(admin)


@router.post("/login", response_model=TokenResponse)
def login(
    payload: LoginRequest,
    request: Request,
    db: Session = Depends(get_db),
) -> TokenResponse:
    settings = get_settings()
    user = db.query(User).filter(User.email == payload.email.lower()).first()
    if not user or not user.is_active or not verify_password(payload.password, user.password_hash):
        record_audit_log(
            db,
            action="auth.login_failed",
            resource_type="user",
            details={"email": payload.email.lower()},
            ip_address=get_client_ip(request),
        )
        db.commit()
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid email or password",
        )

    now = datetime.now(timezone.utc)
    user.last_login_at = now
    raw_refresh = generate_refresh_token()
    session = RefreshTokenSession(
        user_id=user.id,
        token_hash=hash_refresh_token(raw_refresh),
        user_agent=(request.headers.get("user-agent") or "")[:490],
        ip_address=get_client_ip(request),
        expires_at=now + timedelta(days=settings.REFRESH_TOKEN_EXPIRE_DAYS),
    )
    db.add(session)
    record_audit_log(
        db,
        action="auth.login",
        resource_type="user",
        resource_id=str(user.id),
        user=user,
        ip_address=get_client_ip(request),
    )
    db.commit()

    access = create_access_token(
        subject=str(user.id),
        org_id=str(user.organization_id),
        role=user.role.value,
    )
    return TokenResponse(
        access_token=access,
        refresh_token=raw_refresh,
        expires_in=settings.ACCESS_TOKEN_EXPIRE_MINUTES * 60,
    )


@router.post("/refresh", response_model=TokenResponse)
def refresh_token(
    payload: RefreshRequest,
    request: Request,
    db: Session = Depends(get_db),
) -> TokenResponse:
    settings = get_settings()
    token_hash = hash_refresh_token(payload.refresh_token)
    session = (
        db.query(RefreshTokenSession)
        .filter(RefreshTokenSession.token_hash == token_hash)
        .first()
    )
    now = datetime.now(timezone.utc)
    if not session or session.revoked or session.expires_at <= now:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Refresh token is invalid or expired",
        )

    user = db.query(User).filter(User.id == session.user_id, User.is_active.is_(True)).first()
    if not user:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Account inactive")

    # Rotate refresh token
    session.revoked = True
    new_raw = generate_refresh_token()
    new_session = RefreshTokenSession(
        user_id=user.id,
        token_hash=hash_refresh_token(new_raw),
        user_agent=(request.headers.get("user-agent") or "")[:490],
        ip_address=get_client_ip(request),
        expires_at=now + timedelta(days=settings.REFRESH_TOKEN_EXPIRE_DAYS),
    )
    db.add(new_session)
    db.commit()

    access = create_access_token(
        subject=str(user.id),
        org_id=str(user.organization_id),
        role=user.role.value,
    )
    return TokenResponse(
        access_token=access,
        refresh_token=new_raw,
        expires_in=settings.ACCESS_TOKEN_EXPIRE_MINUTES * 60,
    )


@router.post("/logout")
def logout(
    payload: RefreshRequest,
    request: Request,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> Dict[str, str]:
    token_hash = hash_refresh_token(payload.refresh_token)
    session = (
        db.query(RefreshTokenSession)
        .filter(RefreshTokenSession.token_hash == token_hash, RefreshTokenSession.user_id == current_user.id)
        .first()
    )
    if session:
        session.revoked = True
    record_audit_log(
        db,
        action="auth.logout",
        resource_type="user",
        resource_id=str(current_user.id),
        user=current_user,
        ip_address=get_client_ip(request),
    )
    db.commit()
    return {"status": "logged_out"}


@router.get("/me", response_model=UserOut)
def get_me(current_user: User = Depends(get_current_user)) -> UserOut:
    return _user_to_out(current_user)
