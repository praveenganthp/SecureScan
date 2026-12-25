import uuid
from datetime import datetime
from typing import List, Optional

from sqlalchemy import Boolean, DateTime, Enum, Float, ForeignKey, Index, Integer, String, Text
from sqlalchemy.dialects.postgresql import JSONB, UUID
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.core.database import Base
from app.models.core import utcnow
from app.models.enums import (
    AuthMethod,
    Confidence,
    FindingSource,
    ProjectEnvironment,
    ReportFormat,
    ScanProfile,
    ScanStatus,
    Severity,
    ValidationStatus,
)


class AuthenticationProfile(Base):
    __tablename__ = "authentication_profiles"

    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    organization_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False, index=True
    )
    project_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("projects.id", ondelete="CASCADE"), nullable=False, index=True
    )
    name: Mapped[str] = mapped_column(String(200), nullable=False)
    auth_method: Mapped[AuthMethod] = mapped_column(
        Enum(AuthMethod, values_callable=lambda x: [e.value for e in x]),
        default=AuthMethod.NONE,
        nullable=False,
    )
    login_url: Mapped[Optional[str]] = mapped_column(String(1024), nullable=True)
    username_selector: Mapped[Optional[str]] = mapped_column(String(300), nullable=True)
    password_selector: Mapped[Optional[str]] = mapped_column(String(300), nullable=True)
    submit_selector: Mapped[Optional[str]] = mapped_column(String(300), nullable=True)
    success_indicator: Mapped[Optional[str]] = mapped_column(String(500), nullable=True)
    logged_out_indicator: Mapped[Optional[str]] = mapped_column(String(500), nullable=True)
    post_login_url: Mapped[Optional[str]] = mapped_column(String(1024), nullable=True)
    # Encrypted JSON payload holding secrets (username/password/cookies/bearer/headers/storage_state/secondary_account)
    encrypted_credentials: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, onupdate=utcnow, nullable=False
    )


class ScanConfiguration(Base):
    __tablename__ = "scan_configurations"

    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    organization_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False, index=True
    )
    project_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("projects.id", ondelete="CASCADE"), nullable=False, index=True
    )
    auth_profile_id: Mapped[Optional[uuid.UUID]] = mapped_column(
        UUID(as_uuid=True), ForeignKey("authentication_profiles.id", ondelete="SET NULL"), nullable=True
    )
    target_url: Mapped[str] = mapped_column(String(1024), nullable=False)
    environment: Mapped[ProjectEnvironment] = mapped_column(
        Enum(ProjectEnvironment, values_callable=lambda x: [e.value for e in x]),
        default=ProjectEnvironment.STAGING,
        nullable=False,
    )
    scan_profile: Mapped[ScanProfile] = mapped_column(
        Enum(ScanProfile, values_callable=lambda x: [e.value for e in x]),
        default=ScanProfile.BASELINE,
        nullable=False,
    )
    approved_domains: Mapped[List[str]] = mapped_column(JSONB, default=list, nullable=False)
    include_patterns: Mapped[List[str]] = mapped_column(JSONB, default=list, nullable=False)
    exclude_patterns: Mapped[List[str]] = mapped_column(JSONB, default=list, nullable=False)
    approved_api_paths: Mapped[List[str]] = mapped_column(JSONB, default=list, nullable=False)
    openapi_spec_url: Mapped[Optional[str]] = mapped_column(String(1024), nullable=True)
    openapi_spec_content: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    max_crawl_depth: Mapped[int] = mapped_column(Integer, default=3, nullable=False)
    max_pages: Mapped[int] = mapped_column(Integer, default=100, nullable=False)
    max_requests_per_second: Mapped[float] = mapped_column(Float, default=5.0, nullable=False)
    scan_duration_limit_seconds: Mapped[int] = mapped_column(Integer, default=1800, nullable=False)
    allow_active_scanning: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    production_safeguard_confirmed: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    authorization_confirmed: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    custom_policies: Mapped[dict] = mapped_column(JSONB, default=dict, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)

    auth_profile: Mapped[Optional["AuthenticationProfile"]] = relationship()


class ScanJob(Base):
    __tablename__ = "scan_jobs"
    __table_args__ = (
        Index("ix_scan_jobs_org_project_created", "organization_id", "project_id", "created_at"),
    )

    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    organization_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False, index=True
    )
    project_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("projects.id", ondelete="CASCADE"), nullable=False, index=True
    )
    config_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("scan_configurations.id", ondelete="CASCADE"), nullable=False
    )
    initiated_by: Mapped[Optional[uuid.UUID]] = mapped_column(
        UUID(as_uuid=True), ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    name: Mapped[str] = mapped_column(String(200), nullable=False)
    description: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    target_url: Mapped[str] = mapped_column(String(1024), nullable=False)
    scan_profile: Mapped[ScanProfile] = mapped_column(
        Enum(ScanProfile, values_callable=lambda x: [e.value for e in x]), nullable=False
    )
    status: Mapped[ScanStatus] = mapped_column(
        Enum(ScanStatus, values_callable=lambda x: [e.value for e in x]),
        default=ScanStatus.CREATED,
        nullable=False,
        index=True,
    )
    current_stage: Mapped[str] = mapped_column(String(64), default="created", nullable=False)
    current_scanner: Mapped[Optional[str]] = mapped_column(String(120), nullable=True)
    current_url: Mapped[Optional[str]] = mapped_column(String(1024), nullable=True)
    progress_percent: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    celery_task_id: Mapped[Optional[str]] = mapped_column(String(128), nullable=True)
    cancellation_requested: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)

    # Honest coverage metrics
    pages_discovered: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    pages_queued: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    pages_visited: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    pages_crawled: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    pages_tested: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    pages_failed: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    pages_skipped: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    endpoints_discovered: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    endpoints_tested: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    forms_discovered: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    inputs_discovered: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    passive_alerts_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    active_findings_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    discovery_coverage_json: Mapped[dict] = mapped_column(JSONB, default=dict, nullable=False)

    # Risk & engine metadata
    risk_score: Mapped[float] = mapped_column(Float, default=0.0, nullable=False)
    tool_versions: Mapped[dict] = mapped_column(JSONB, default=dict, nullable=False)
    limitations: Mapped[List[dict]] = mapped_column(JSONB, default=list, nullable=False)
    auth_verified: Mapped[Optional[bool]] = mapped_column(Boolean, nullable=True)
    error_message: Mapped[Optional[str]] = mapped_column(Text, nullable=True)

    started_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    completed_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)

    config: Mapped["ScanConfiguration"] = relationship()
    stages: Mapped[List["ScanStage"]] = relationship(back_populates="scan", cascade="all, delete-orphan")
    logs: Mapped[List["ScanLog"]] = relationship(back_populates="scan", cascade="all, delete-orphan")
    pages: Mapped[List["DiscoveredPage"]] = relationship(back_populates="scan", cascade="all, delete-orphan")
    endpoints: Mapped[List["DiscoveredEndpoint"]] = relationship(back_populates="scan", cascade="all, delete-orphan")
    assets: Mapped[List["DiscoveredAsset"]] = relationship(back_populates="scan", cascade="all, delete-orphan")


class ScanStage(Base):
    __tablename__ = "scan_stages"

    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    scan_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("scan_jobs.id", ondelete="CASCADE"), nullable=False, index=True
    )
    stage_name: Mapped[str] = mapped_column(String(80), nullable=False)
    status: Mapped[str] = mapped_column(String(32), default="pending", nullable=False)
    details: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    started_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    completed_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)

    scan: Mapped["ScanJob"] = relationship(back_populates="stages")


class ScanLog(Base):
    __tablename__ = "scan_logs"

    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    scan_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("scan_jobs.id", ondelete="CASCADE"), nullable=False, index=True
    )
    level: Mapped[str] = mapped_column(String(20), default="INFO", nullable=False)
    stage: Mapped[str] = mapped_column(String(64), nullable=False)
    message: Mapped[str] = mapped_column(Text, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)

    scan: Mapped["ScanJob"] = relationship(back_populates="logs")


class DiscoveredPage(Base):
    __tablename__ = "discovered_pages"

    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    scan_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("scan_jobs.id", ondelete="CASCADE"), nullable=False, index=True
    )
    url: Mapped[str] = mapped_column(String(2048), nullable=False)
    normalized_url: Mapped[str] = mapped_column(String(2048), nullable=False)
    status_code: Mapped[Optional[int]] = mapped_column(Integer, nullable=True)
    content_type: Mapped[Optional[str]] = mapped_column(String(200), nullable=True)
    title: Mapped[Optional[str]] = mapped_column(String(500), nullable=True)
    depth: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    authenticated: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    crawl_status: Mapped[str] = mapped_column(String(32), default="discovered", nullable=False)
    tested: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    forms_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    inputs_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    redirect_to: Mapped[Optional[str]] = mapped_column(String(2048), nullable=True)
    error_reason: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    discovered_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)

    scan: Mapped["ScanJob"] = relationship(back_populates="pages")


class DiscoveredEndpoint(Base):
    __tablename__ = "discovered_endpoints"

    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    scan_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("scan_jobs.id", ondelete="CASCADE"), nullable=False, index=True
    )
    url: Mapped[str] = mapped_column(String(2048), nullable=False)
    path: Mapped[str] = mapped_column(String(1024), nullable=False)
    http_method: Mapped[str] = mapped_column(String(16), default="GET", nullable=False)
    source: Mapped[str] = mapped_column(String(64), default="playwright", nullable=False)
    parameters: Mapped[List[dict]] = mapped_column(JSONB, default=list, nullable=False)
    request_content_type: Mapped[Optional[str]] = mapped_column(String(200), nullable=True)
    response_content_type: Mapped[Optional[str]] = mapped_column(String(200), nullable=True)
    status_code: Mapped[Optional[int]] = mapped_column(Integer, nullable=True)
    auth_required: Mapped[Optional[bool]] = mapped_column(Boolean, nullable=True)
    tested: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    discovered_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)

    scan: Mapped["ScanJob"] = relationship(back_populates="endpoints")


class DiscoveredAsset(Base):
    __tablename__ = "discovered_assets"

    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    scan_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("scan_jobs.id", ondelete="CASCADE"), nullable=False, index=True
    )
    asset_type: Mapped[str] = mapped_column(String(64), nullable=False)  # script, form, cookie, openapi, header
    url: Mapped[str] = mapped_column(String(2048), nullable=False)
    metadata_json: Mapped[dict] = mapped_column(JSONB, default=dict, nullable=False)
    discovered_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)

    scan: Mapped["ScanJob"] = relationship(back_populates="assets")


class Vulnerability(Base):
    __tablename__ = "vulnerabilities"
    __table_args__ = (
        Index("ix_vuln_org_proj_sev", "organization_id", "project_id", "severity"),
        Index("ix_vuln_fingerprint", "project_id", "fingerprint"),
    )

    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    finding_key: Mapped[str] = mapped_column(String(32), unique=True, nullable=False, index=True)
    organization_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False, index=True
    )
    project_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("projects.id", ondelete="CASCADE"), nullable=False, index=True
    )
    first_scan_id: Mapped[Optional[uuid.UUID]] = mapped_column(
        UUID(as_uuid=True), ForeignKey("scan_jobs.id", ondelete="SET NULL"), nullable=True
    )
    last_scan_id: Mapped[Optional[uuid.UUID]] = mapped_column(
        UUID(as_uuid=True), ForeignKey("scan_jobs.id", ondelete="SET NULL"), nullable=True, index=True
    )
    fingerprint: Mapped[str] = mapped_column(String(64), nullable=False)
    title: Mapped[str] = mapped_column(String(400), nullable=False)
    category: Mapped[str] = mapped_column(String(120), nullable=False)
    source_type: Mapped[FindingSource] = mapped_column(
        Enum(FindingSource, values_callable=lambda x: [e.value for e in x]),
        default=FindingSource.DAST,
        nullable=False,
    )
    affected_url: Mapped[str] = mapped_column(String(2048), nullable=False)
    http_method: Mapped[Optional[str]] = mapped_column(String(16), nullable=True)
    parameter: Mapped[Optional[str]] = mapped_column(String(300), nullable=True)
    cwe_id: Mapped[Optional[str]] = mapped_column(String(32), nullable=True)
    owasp_category: Mapped[Optional[str]] = mapped_column(String(120), nullable=True)
    wstg_id: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    wstg_version: Mapped[Optional[str]] = mapped_column(String(16), nullable=True)
    asvs_id: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    asvs_version: Mapped[Optional[str]] = mapped_column(String(16), nullable=True)
    cve_id: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    cvss_score: Mapped[Optional[float]] = mapped_column(Float, nullable=True)
    cvss_version: Mapped[Optional[str]] = mapped_column(String(16), nullable=True)
    risk_score: Mapped[float] = mapped_column(Float, default=0.0, nullable=False)
    risk_breakdown_json: Mapped[dict] = mapped_column(JSONB, default=dict, nullable=False)

    severity: Mapped[Severity] = mapped_column(
        Enum(Severity, values_callable=lambda x: [e.value for e in x]), nullable=False, index=True
    )
    confidence: Mapped[Confidence] = mapped_column(
        Enum(Confidence, values_callable=lambda x: [e.value for e in x]), nullable=False
    )
    validation_status: Mapped[ValidationStatus] = mapped_column(
        Enum(ValidationStatus, values_callable=lambda x: [e.value for e in x]),
        default=ValidationStatus.POTENTIAL,
        nullable=False,
        index=True,
    )
    status_justification: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    description: Mapped[str] = mapped_column(Text, nullable=False)
    impact: Mapped[str] = mapped_column(Text, nullable=False)
    remediation: Mapped[str] = mapped_column(Text, nullable=False)
    references_list: Mapped[List[str]] = mapped_column(JSONB, default=list, nullable=False)
    scanner_name: Mapped[str] = mapped_column(String(120), nullable=False)
    scanner_version: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    retest_status: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    occurrence_count: Mapped[int] = mapped_column(Integer, default=1, nullable=False)

    assigned_to: Mapped[Optional[uuid.UUID]] = mapped_column(
        UUID(as_uuid=True), ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    due_date: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    remediation_notes: Mapped[Optional[str]] = mapped_column(Text, nullable=True)

    first_discovered_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)
    last_observed_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)

    assignee: Mapped[Optional["User"]] = relationship(foreign_keys=[assigned_to])
    evidence_items: Mapped[List["FindingEvidence"]] = relationship(
        back_populates="vulnerability", cascade="all, delete-orphan"
    )
    comments: Mapped[List["FindingComment"]] = relationship(
        back_populates="vulnerability", cascade="all, delete-orphan"
    )
    retests: Mapped[List["RetestRecord"]] = relationship(
        back_populates="vulnerability", cascade="all, delete-orphan"
    )


class FindingEvidence(Base):
    __tablename__ = "finding_evidence"

    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    vulnerability_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("vulnerabilities.id", ondelete="CASCADE"), nullable=False, index=True
    )
    scan_id: Mapped[Optional[uuid.UUID]] = mapped_column(
        UUID(as_uuid=True), ForeignKey("scan_jobs.id", ondelete="SET NULL"), nullable=True
    )
    sanitized_request: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    sanitized_response: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    poc_details: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    scanner_evidence: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    file_path: Mapped[Optional[str]] = mapped_column(String(1024), nullable=True)
    line_number: Mapped[Optional[int]] = mapped_column(Integer, nullable=True)
    captured_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)

    vulnerability: Mapped["Vulnerability"] = relationship(back_populates="evidence_items")


class FindingComment(Base):
    __tablename__ = "finding_comments"

    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    vulnerability_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("vulnerabilities.id", ondelete="CASCADE"), nullable=False, index=True
    )
    author_id: Mapped[Optional[uuid.UUID]] = mapped_column(
        UUID(as_uuid=True), ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    body: Mapped[str] = mapped_column(Text, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)

    vulnerability: Mapped["Vulnerability"] = relationship(back_populates="comments")
    author: Mapped[Optional["User"]] = relationship(foreign_keys=[author_id])


class RemediationAssignment(Base):
    __tablename__ = "remediation_assignments"

    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    vulnerability_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("vulnerabilities.id", ondelete="CASCADE"), nullable=False, index=True
    )
    assigned_to: Mapped[Optional[uuid.UUID]] = mapped_column(
        UUID(as_uuid=True), ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    assigned_by: Mapped[Optional[uuid.UUID]] = mapped_column(
        UUID(as_uuid=True), ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    due_date: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    notes: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)


class RetestRecord(Base):
    __tablename__ = "retest_records"

    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    vulnerability_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("vulnerabilities.id", ondelete="CASCADE"), nullable=False, index=True
    )
    scan_id: Mapped[Optional[uuid.UUID]] = mapped_column(
        UUID(as_uuid=True), ForeignKey("scan_jobs.id", ondelete="SET NULL"), nullable=True
    )
    triggered_by: Mapped[Optional[uuid.UUID]] = mapped_column(
        UUID(as_uuid=True), ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    previous_status: Mapped[str] = mapped_column(String(64), nullable=False)
    new_status: Mapped[str] = mapped_column(String(64), nullable=False)
    outcome: Mapped[str] = mapped_column(String(64), nullable=False)  # fixed, still_open, error
    details: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    tested_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)

    vulnerability: Mapped["Vulnerability"] = relationship(back_populates="retests")


class ScanReport(Base):
    __tablename__ = "scan_reports"

    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    report_identifier: Mapped[str] = mapped_column(String(64), unique=True, nullable=False, index=True)
    organization_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False, index=True
    )
    project_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("projects.id", ondelete="CASCADE"), nullable=False, index=True
    )
    scan_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("scan_jobs.id", ondelete="CASCADE"), nullable=False, index=True
    )
    generated_by: Mapped[Optional[uuid.UUID]] = mapped_column(
        UUID(as_uuid=True), ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    title: Mapped[str] = mapped_column(String(300), nullable=False)
    report_format: Mapped[ReportFormat] = mapped_column(
        Enum(ReportFormat, values_callable=lambda x: [e.value for e in x]), nullable=False
    )
    classification: Mapped[str] = mapped_column(String(64), default="CONFIDENTIAL", nullable=False)
    file_path: Mapped[str] = mapped_column(String(1024), nullable=False)
    file_size_bytes: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    summary_snapshot: Mapped[dict] = mapped_column(JSONB, default=dict, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)


class Integration(Base):
    __tablename__ = "integrations"

    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    organization_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False, index=True
    )
    project_id: Mapped[Optional[uuid.UUID]] = mapped_column(
        UUID(as_uuid=True), ForeignKey("projects.id", ondelete="CASCADE"), nullable=True
    )
    integration_type: Mapped[str] = mapped_column(String(64), nullable=False)  # zap, git, webhook, jira
    name: Mapped[str] = mapped_column(String(200), nullable=False)
    config_json: Mapped[dict] = mapped_column(JSONB, default=dict, nullable=False)
    encrypted_secret: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    is_enabled: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)


class AuditLog(Base):
    __tablename__ = "audit_logs"
    __table_args__ = (Index("ix_audit_org_created", "organization_id", "created_at"),)

    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    organization_id: Mapped[Optional[uuid.UUID]] = mapped_column(
        UUID(as_uuid=True), ForeignKey("organizations.id", ondelete="SET NULL"), nullable=True
    )
    user_id: Mapped[Optional[uuid.UUID]] = mapped_column(
        UUID(as_uuid=True), ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    action: Mapped[str] = mapped_column(String(120), nullable=False)
    resource_type: Mapped[str] = mapped_column(String(80), nullable=False)
    resource_id: Mapped[Optional[str]] = mapped_column(String(120), nullable=True)
    details: Mapped[dict] = mapped_column(JSONB, default=dict, nullable=False)
    ip_address: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)


class StandardCoverageRecord(Base):
    __tablename__ = "standard_coverage_records"
    __table_args__ = (Index("ix_std_cov_scan_std", "scan_id", "standard_name"),)

    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    scan_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("scan_jobs.id", ondelete="CASCADE"), nullable=False, index=True
    )
    organization_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False, index=True
    )
    project_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("projects.id", ondelete="CASCADE"), nullable=False, index=True
    )
    requirement_id: Mapped[str] = mapped_column(String(64), nullable=False)
    standard_name: Mapped[str] = mapped_column(String(100), nullable=False)
    standard_version: Mapped[str] = mapped_column(String(32), nullable=False)
    description: Mapped[str] = mapped_column(Text, nullable=False)
    applicable_test: Mapped[str] = mapped_column(String(240), nullable=False)
    execution_status: Mapped[str] = mapped_column(
        String(40), nullable=False
    )  # passed, failed, not_tested, not_applicable, needs_manual_review
    evidence: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    result: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)


class ScanPolicy(Base):
    __tablename__ = "scan_policies"

    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    organization_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False, index=True
    )
    project_id: Mapped[Optional[uuid.UUID]] = mapped_column(
        UUID(as_uuid=True), ForeignKey("projects.id", ondelete="CASCADE"), nullable=True
    )
    name: Mapped[str] = mapped_column(String(200), nullable=False)
    description: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    scan_profile: Mapped[ScanProfile] = mapped_column(
        Enum(ScanProfile, values_callable=lambda x: [e.value for e in x]),
        default=ScanProfile.STANDARD,
        nullable=False,
    )
    max_crawl_depth: Mapped[int] = mapped_column(Integer, default=3, nullable=False)
    max_pages: Mapped[int] = mapped_column(Integer, default=100, nullable=False)
    max_requests_per_second: Mapped[float] = mapped_column(Float, default=5.0, nullable=False)
    allow_active_scanning: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    zap_ajax_spider: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    exclude_patterns: Mapped[List[str]] = mapped_column(JSONB, default=list, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)


class ScheduledScan(Base):
    __tablename__ = "scheduled_scans"

    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    organization_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False, index=True
    )
    project_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("projects.id", ondelete="CASCADE"), nullable=False, index=True
    )
    auth_profile_id: Mapped[Optional[uuid.UUID]] = mapped_column(
        UUID(as_uuid=True), ForeignKey("authentication_profiles.id", ondelete="SET NULL"), nullable=True
    )
    policy_id: Mapped[Optional[uuid.UUID]] = mapped_column(
        UUID(as_uuid=True), ForeignKey("scan_policies.id", ondelete="SET NULL"), nullable=True
    )
    created_by: Mapped[Optional[uuid.UUID]] = mapped_column(
        UUID(as_uuid=True), ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    name: Mapped[str] = mapped_column(String(200), nullable=False)
    target_url: Mapped[str] = mapped_column(String(1024), nullable=False)
    environment: Mapped[ProjectEnvironment] = mapped_column(
        Enum(ProjectEnvironment, values_callable=lambda x: [e.value for e in x]),
        default=ProjectEnvironment.STAGING,
        nullable=False,
    )
    scan_profile: Mapped[ScanProfile] = mapped_column(
        Enum(ScanProfile, values_callable=lambda x: [e.value for e in x]),
        default=ScanProfile.BASELINE,
        nullable=False,
    )
    cron_expression: Mapped[str] = mapped_column(String(64), default="0 2 * * 1", nullable=False)
    allow_active_scanning: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    is_enabled: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    last_run_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    next_run_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)
