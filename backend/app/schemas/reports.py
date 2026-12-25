from datetime import datetime
from typing import Any, Dict, List, Optional
from uuid import UUID

from pydantic import BaseModel, Field

from app.models.enums import ReportFormat


class ReportGenerateRequest(BaseModel):
    scan_id: UUID
    report_format: ReportFormat = ReportFormat.PDF
    title: Optional[str] = None
    classification: str = Field(default="CONFIDENTIAL", max_length=64)


class ScanReportOut(BaseModel):
    id: UUID
    report_identifier: str
    project_id: UUID
    project_name: Optional[str] = None
    scan_id: UUID
    title: str
    report_format: ReportFormat
    classification: str
    file_size_bytes: int
    summary_snapshot: Dict[str, Any]
    created_at: datetime


class IntegrationCreateRequest(BaseModel):
    project_id: Optional[UUID] = None
    integration_type: str = Field(min_length=2, max_length=64)
    name: str = Field(min_length=2, max_length=200)
    config_json: Dict[str, Any] = Field(default_factory=dict)
    secret_value: Optional[str] = None
    is_enabled: bool = True


class IntegrationOut(BaseModel):
    id: UUID
    project_id: Optional[UUID]
    integration_type: str
    name: str
    config_json: Dict[str, Any]
    has_secret: bool
    is_enabled: bool
    created_at: datetime


class DashboardSummaryOut(BaseModel):
    total_projects: int
    total_completed_scans: int
    running_scans: int
    total_discovered_urls: int
    total_discovered_endpoints: int
    severity_counts: Dict[str, int]
    confirmed_findings: int
    potential_findings: int
    open_vulnerabilities: int
    fixed_vulnerabilities: int
    average_risk_score: float
    vulnerabilities_by_severity: List[Dict[str, Any]]
    vulnerability_trends: List[Dict[str, Any]]
    findings_by_owasp: List[Dict[str, Any]]
    scan_activity: List[Dict[str, Any]]
    top_affected_projects: List[Dict[str, Any]]
    recent_scans: List[Dict[str, Any]]
