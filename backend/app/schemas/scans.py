from datetime import datetime
from typing import Any, Dict, List, Optional
from uuid import UUID

from pydantic import BaseModel, Field

from app.models.enums import ProjectEnvironment, ScanProfile, ScanStatus


class TargetValidationRequest(BaseModel):
    project_id: Optional[UUID] = None
    target_url: str = Field(min_length=8, max_length=1024)
    environment: ProjectEnvironment = ProjectEnvironment.STAGING


class TargetValidationResponse(BaseModel):
    valid: bool
    normalized_url: Optional[str] = None
    scheme: Optional[str] = None
    hostname: Optional[str] = None
    port: Optional[int] = None
    resolved_ips: List[str] = Field(default_factory=list)
    is_local_target: bool = False
    redirect_destination: Optional[str] = None
    reachable: Optional[bool] = None
    http_status: Optional[int] = None
    errors: List[str] = Field(default_factory=list)
    warnings: List[str] = Field(default_factory=list)


class ScanCreateRequest(BaseModel):
    project_id: UUID
    name: str = Field(min_length=2, max_length=200)
    description: Optional[str] = None
    target_url: str = Field(min_length=8, max_length=1024)
    environment: ProjectEnvironment = ProjectEnvironment.STAGING
    auth_profile_id: Optional[UUID] = None
    # Inline auth creation option for wizard convenience
    inline_auth: Optional[Dict[str, Any]] = None
    scan_profile: ScanProfile = ScanProfile.BASELINE
    approved_domains: List[str] = Field(default_factory=list)
    include_patterns: List[str] = Field(default_factory=list)
    exclude_patterns: List[str] = Field(default_factory=list)
    approved_api_paths: List[str] = Field(default_factory=list)
    openapi_spec_url: Optional[str] = None
    openapi_spec_content: Optional[str] = None
    max_crawl_depth: int = Field(default=3, ge=1, le=10)
    max_pages: int = Field(default=100, ge=1, le=2000)
    max_requests_per_second: float = Field(default=5.0, ge=0.5, le=25.0)
    scan_duration_limit_seconds: int = Field(default=1800, ge=60, le=14400)
    allow_active_scanning: bool = False
    production_safeguard_confirmed: bool = False
    authorization_confirmed: bool = False
    custom_policies: Dict[str, Any] = Field(default_factory=dict)
    auto_start: bool = False


class ScanStageOut(BaseModel):
    id: UUID
    stage_name: str
    status: str
    details: Optional[str] = None
    started_at: Optional[datetime] = None
    completed_at: Optional[datetime] = None

    model_config = {"from_attributes": True}


class ScanLogOut(BaseModel):
    id: UUID
    level: str
    stage: str
    message: str
    created_at: datetime

    model_config = {"from_attributes": True}


class ScanJobOut(BaseModel):
    id: UUID
    organization_id: UUID
    project_id: UUID
    project_name: Optional[str] = None
    name: str
    description: Optional[str] = None
    target_url: str
    scan_profile: ScanProfile
    status: ScanStatus
    current_stage: str
    current_scanner: Optional[str] = None
    current_url: Optional[str] = None
    progress_percent: int
    cancellation_requested: bool
    pages_discovered: int
    pages_queued: int = 0
    pages_visited: int = 0
    pages_crawled: int
    pages_tested: int
    pages_failed: int
    pages_skipped: int
    endpoints_discovered: int
    endpoints_tested: int
    forms_discovered: int
    inputs_discovered: int
    passive_alerts_count: int
    active_findings_count: int
    risk_score: float
    discovery_coverage_json: Dict[str, Any] = Field(default_factory=dict)
    tool_versions: Dict[str, Any] = Field(default_factory=dict)
    limitations: List[Dict[str, Any]] = Field(default_factory=list)
    auth_verified: Optional[bool] = None
    error_message: Optional[str] = None
    started_at: Optional[datetime] = None
    completed_at: Optional[datetime] = None
    created_at: datetime
    findings_summary: Dict[str, int] = Field(default_factory=dict)


class ScanProgressOut(BaseModel):
    scan_id: UUID
    status: ScanStatus
    current_stage: str
    current_scanner: Optional[str] = None
    current_url: Optional[str] = None
    progress_percent: int
    pages_discovered: int
    pages_queued: int = 0
    pages_visited: int = 0
    pages_crawled: int
    pages_tested: int
    pages_failed: int
    pages_skipped: int
    endpoints_discovered: int
    endpoints_tested: int
    passive_alerts_count: int
    active_findings_count: int
    elapsed_seconds: int
    discovery_coverage_json: Dict[str, Any] = Field(default_factory=dict)
    stages: List[ScanStageOut]
    recent_logs: List[ScanLogOut]
    limitations: List[Dict[str, Any]] = Field(default_factory=list)
    error_message: Optional[str] = None


class StandardCoverageOut(BaseModel):
    id: UUID
    requirement_id: str
    standard_name: str
    standard_version: str
    description: str
    applicable_test: str
    execution_status: str
    evidence: Optional[str]
    result: Optional[str]

    model_config = {"from_attributes": True}


class DiscoveredPageOut(BaseModel):
    id: UUID
    url: str
    normalized_url: str
    status_code: Optional[int]
    content_type: Optional[str]
    title: Optional[str]
    depth: int
    authenticated: bool
    crawl_status: str
    tested: bool
    forms_count: int
    inputs_count: int
    redirect_to: Optional[str]
    error_reason: Optional[str]
    discovered_at: datetime

    model_config = {"from_attributes": True}


class DiscoveredEndpointOut(BaseModel):
    id: UUID
    url: str
    path: str
    http_method: str
    source: str
    parameters: List[Dict[str, Any]]
    request_content_type: Optional[str]
    response_content_type: Optional[str]
    status_code: Optional[int]
    auth_required: Optional[bool]
    tested: bool
    discovered_at: datetime

    model_config = {"from_attributes": True}


class DiscoveredAssetOut(BaseModel):
    id: UUID
    asset_type: str
    url: str
    metadata_json: Dict[str, Any]
    discovered_at: datetime

    model_config = {"from_attributes": True}
