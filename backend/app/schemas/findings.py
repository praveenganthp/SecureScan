from datetime import datetime
from typing import Any, Dict, List, Optional
from uuid import UUID

from pydantic import BaseModel, Field

from app.models.enums import Confidence, FindingSource, Severity, ValidationStatus


class FindingEvidenceOut(BaseModel):
    id: UUID
    scan_id: Optional[UUID]
    sanitized_request: Optional[str]
    sanitized_response: Optional[str]
    poc_details: Optional[str]
    scanner_evidence: Optional[str]
    file_path: Optional[str]
    line_number: Optional[int]
    captured_at: datetime

    model_config = {"from_attributes": True}


class FindingCommentOut(BaseModel):
    id: UUID
    author_id: Optional[UUID]
    author_name: Optional[str] = None
    body: str
    created_at: datetime


class RetestRecordOut(BaseModel):
    id: UUID
    scan_id: Optional[UUID]
    previous_status: str
    new_status: str
    outcome: str
    details: Optional[str]
    tested_at: datetime

    model_config = {"from_attributes": True}


class VulnerabilityOut(BaseModel):
    id: UUID
    finding_key: str
    project_id: UUID
    project_name: Optional[str] = None
    first_scan_id: Optional[UUID]
    last_scan_id: Optional[UUID]
    title: str
    category: str
    source_type: FindingSource
    affected_url: str
    http_method: Optional[str]
    parameter: Optional[str]
    cwe_id: Optional[str]
    owasp_category: Optional[str]
    wstg_id: Optional[str] = None
    wstg_version: Optional[str] = None
    asvs_id: Optional[str] = None
    asvs_version: Optional[str] = None
    cve_id: Optional[str]
    cvss_score: Optional[float]
    cvss_version: Optional[str]
    risk_score: float
    risk_breakdown_json: Dict[str, Any] = Field(default_factory=dict)
    severity: Severity
    confidence: Confidence
    validation_status: ValidationStatus
    status_justification: Optional[str]
    description: str
    impact: str
    remediation: str
    references_list: List[str]
    scanner_name: str
    scanner_version: Optional[str]
    retest_status: Optional[str]
    occurrence_count: int
    assigned_to: Optional[UUID]
    assignee_name: Optional[str] = None
    due_date: Optional[datetime]
    remediation_notes: Optional[str]
    first_discovered_at: datetime
    last_observed_at: datetime


class VulnerabilityDetailOut(VulnerabilityOut):
    evidence_items: List[FindingEvidenceOut] = Field(default_factory=list)
    comments: List[FindingCommentOut] = Field(default_factory=list)
    retests: List[RetestRecordOut] = Field(default_factory=list)


class FindingUpdateRequest(BaseModel):
    validation_status: Optional[ValidationStatus] = None
    status_justification: Optional[str] = None
    assigned_to: Optional[UUID] = None
    due_date: Optional[datetime] = None
    remediation_notes: Optional[str] = None


class FindingCommentCreate(BaseModel):
    body: str = Field(min_length=1, max_length=4000)


class ScanComparisonResponse(BaseModel):
    baseline_scan_id: UUID
    current_scan_id: UUID
    baseline_risk_score: float
    current_risk_score: float
    risk_score_delta: float
    fixed_findings: List[VulnerabilityOut]
    still_open_findings: List[VulnerabilityOut]
    reopened_findings: List[VulnerabilityOut]
    newly_discovered_findings: List[VulnerabilityOut]
