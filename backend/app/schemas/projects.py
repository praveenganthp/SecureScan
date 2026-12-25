from datetime import datetime
from typing import List, Optional
from uuid import UUID

from pydantic import BaseModel, Field

from app.models.enums import AuthMethod, ProjectEnvironment, UserRole


class ProjectCreate(BaseModel):
    name: str = Field(min_length=2, max_length=200)
    description: Optional[str] = None
    environment: ProjectEnvironment = ProjectEnvironment.STAGING
    target_domains: List[str] = Field(default_factory=list)
    authorized_scope_summary: Optional[str] = None
    default_policy: Optional[dict] = None


class ProjectUpdate(BaseModel):
    name: Optional[str] = Field(default=None, min_length=2, max_length=200)
    description: Optional[str] = None
    environment: Optional[ProjectEnvironment] = None
    target_domains: Optional[List[str]] = None
    authorized_scope_summary: Optional[str] = None
    default_policy: Optional[dict] = None
    is_archived: Optional[bool] = None


class ProjectOut(BaseModel):
    id: UUID
    organization_id: UUID
    owner_id: Optional[UUID]
    owner_name: Optional[str] = None
    name: str
    description: Optional[str]
    environment: ProjectEnvironment
    target_domains: List[str]
    authorized_scope_summary: Optional[str]
    is_archived: bool
    last_scan_at: Optional[datetime]
    created_at: datetime
    updated_at: datetime
    scan_count: int = 0
    open_vulnerabilities_count: int = 0


class AuthorizedTargetCreate(BaseModel):
    project_id: UUID
    base_url: str = Field(min_length=8, max_length=1024)
    environment: ProjectEnvironment = ProjectEnvironment.STAGING
    authorization_confirmed: bool = False
    notes: Optional[str] = None


class AuthorizedTargetOut(BaseModel):
    id: UUID
    project_id: UUID
    base_url: str
    domain: str
    environment: ProjectEnvironment
    verification_token: str
    domain_verified: bool
    authorization_confirmed: bool
    authorization_confirmed_at: Optional[datetime]
    notes: Optional[str]
    created_at: datetime

    model_config = {"from_attributes": True}


class AuthProfileCreate(BaseModel):
    project_id: UUID
    name: str = Field(min_length=2, max_length=200)
    auth_method: AuthMethod = AuthMethod.NONE
    login_url: Optional[str] = None
    username_selector: Optional[str] = None
    password_selector: Optional[str] = None
    submit_selector: Optional[str] = None
    success_indicator: Optional[str] = None
    logged_out_indicator: Optional[str] = None
    post_login_url: Optional[str] = None
    # Secret payload (encrypted at rest, never returned in GET responses)
    username: Optional[str] = None
    password: Optional[str] = None
    cookie_header: Optional[str] = None
    bearer_token: Optional[str] = None
    custom_headers: Optional[dict] = None
    api_auth_payload: Optional[dict] = None
    assisted_storage_state: Optional[dict] = None
    secondary_account_headers: Optional[dict] = None
    two_account_test_plan: Optional[dict] = None


class AuthProfileRotateRequest(BaseModel):
    password: Optional[str] = None
    cookie_header: Optional[str] = None
    bearer_token: Optional[str] = None
    custom_headers: Optional[dict] = None
    api_auth_payload: Optional[dict] = None
    assisted_storage_state: Optional[dict] = None
    secondary_account_headers: Optional[dict] = None
    two_account_test_plan: Optional[dict] = None


class ProjectMemberCreate(BaseModel):
    user_id: UUID
    role: UserRole = UserRole.DEVELOPER


class ProjectMemberOut(BaseModel):
    id: UUID
    project_id: UUID
    user_id: UUID
    email: str
    full_name: str
    role: UserRole
    created_at: datetime


class AuthProfileOut(BaseModel):
    id: UUID
    project_id: UUID
    name: str
    auth_method: AuthMethod
    login_url: Optional[str]
    username_selector: Optional[str]
    password_selector: Optional[str]
    submit_selector: Optional[str]
    success_indicator: Optional[str]
    logged_out_indicator: Optional[str]
    post_login_url: Optional[str]
    has_credentials: bool
    created_at: datetime
    updated_at: datetime
