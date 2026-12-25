from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, List, Optional

from app.models.enums import Confidence, FindingSource, Severity, ValidationStatus


@dataclass
class NormalizedFinding:
    title: str
    category: str
    source_type: FindingSource
    affected_url: str
    severity: Severity
    confidence: Confidence
    description: str
    impact: str
    remediation: str
    scanner_name: str
    scanner_version: Optional[str] = None
    http_method: Optional[str] = None
    parameter: Optional[str] = None
    cwe_id: Optional[str] = None
    owasp_category: Optional[str] = None
    cve_id: Optional[str] = None
    cvss_score: Optional[float] = None
    cvss_version: Optional[str] = None
    references: List[str] = field(default_factory=list)
    sanitized_request: Optional[str] = None
    sanitized_response: Optional[str] = None
    poc_details: Optional[str] = None
    scanner_evidence: Optional[str] = None
    file_path: Optional[str] = None
    line_number: Optional[int] = None
    suggested_status: Optional[ValidationStatus] = None


@dataclass
class DiscoveredPageResult:
    url: str
    normalized_url: str
    status_code: Optional[int] = None
    content_type: Optional[str] = None
    title: Optional[str] = None
    depth: int = 0
    authenticated: bool = False
    crawl_status: str = "discovered"  # discovered, crawled, failed, skipped
    tested: bool = False
    forms_count: int = 0
    inputs_count: int = 0
    redirect_to: Optional[str] = None
    error_reason: Optional[str] = None
    forms_metadata: List[Dict[str, Any]] = field(default_factory=list)
    script_urls: List[str] = field(default_factory=list)


@dataclass
class DiscoveredEndpointResult:
    url: str
    path: str
    http_method: str = "GET"
    source: str = "playwright"
    parameters: List[Dict[str, Any]] = field(default_factory=list)
    request_content_type: Optional[str] = None
    response_content_type: Optional[str] = None
    status_code: Optional[int] = None
    auth_required: Optional[bool] = None
    tested: bool = False


@dataclass
class ScannerLimitation:
    scanner: str
    reason: str
    impact: str


@dataclass
class ScannerExecutionResult:
    scanner_name: str
    scanner_version: Optional[str] = None
    findings: List[NormalizedFinding] = field(default_factory=list)
    pages_tested: int = 0
    endpoints_tested: int = 0
    limitations: List[ScannerLimitation] = field(default_factory=list)
    metadata: Dict[str, Any] = field(default_factory=dict)


@dataclass
class ScanContextData:
    scan_id: str
    target_url: str
    approved_domains: List[str]
    include_patterns: List[str]
    exclude_patterns: List[str]
    approved_api_paths: List[str]
    max_crawl_depth: int
    max_pages: int
    rate_limit_rps: float
    duration_limit_seconds: int
    allow_active_scanning: bool
    scan_profile: str
    allow_local_targets: bool
    auth_method: str = "none"
    auth_config: Dict[str, Any] = field(default_factory=dict)
    auth_secrets: Dict[str, Any] = field(default_factory=dict)
    session_cookies: List[Dict[str, Any]] = field(default_factory=list)
    session_headers: Dict[str, str] = field(default_factory=dict)
    discovered_pages: List[DiscoveredPageResult] = field(default_factory=list)
    discovered_endpoints: List[DiscoveredEndpointResult] = field(default_factory=list)
    openapi_spec_url: Optional[str] = None
    openapi_spec_content: Optional[str] = None
    known_secrets: List[str] = field(default_factory=list)
    log_fn: Optional[Callable[[str, str, str], None]] = None
    is_cancelled_fn: Optional[Callable[[], bool]] = None

    def log(self, level: str, stage: str, message: str) -> None:
        if self.log_fn:
            self.log_fn(level, stage, message)

    def is_cancelled(self) -> bool:
        return bool(self.is_cancelled_fn and self.is_cancelled_fn())


class ScannerAdapter(ABC):
    name: str

    @abstractmethod
    def run(self, ctx: ScanContextData) -> ScannerExecutionResult:
        raise NotImplementedError
