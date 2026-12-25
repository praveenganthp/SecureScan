import enum


class UserRole(str, enum.Enum):
    SUPER_ADMIN = "super_admin"
    ORG_ADMIN = "org_admin"
    SECURITY_ENGINEER = "security_engineer"
    DEVELOPER = "developer"
    AUDITOR = "auditor"


class ProjectEnvironment(str, enum.Enum):
    DEVELOPMENT = "development"
    STAGING = "staging"
    PRODUCTION = "production"


class AuthMethod(str, enum.Enum):
    NONE = "none"
    FORM = "form"
    COOKIE = "cookie"
    BEARER = "bearer"
    HEADERS = "headers"
    API = "api"
    ASSISTED = "assisted"


class ScanProfile(str, enum.Enum):
    PASSIVE = "passive"
    BASELINE = "baseline"
    STANDARD = "standard"
    COMPREHENSIVE = "comprehensive"
    API = "api"
    CUSTOM = "custom"


class ScanStatus(str, enum.Enum):
    CREATED = "created"
    VALIDATING_TARGET = "validating_target"
    INITIALIZING = "initializing"
    AUTHENTICATING = "authenticating"
    DISCOVERING = "discovering"
    CRAWLING = "crawling"
    PASSIVE_SCANNING = "passive_scanning"
    ACTIVE_SCANNING = "active_scanning"
    ANALYZING = "analyzing"
    GENERATING_REPORT = "generating_report"
    COMPLETED = "completed"
    FAILED = "failed"
    CANCELLED = "cancelled"


class Severity(str, enum.Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "informational"


class Confidence(str, enum.Enum):
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"


class ValidationStatus(str, enum.Enum):
    CONFIRMED = "confirmed"
    POTENTIAL = "potential"
    FALSE_POSITIVE = "false_positive"
    NEEDS_MANUAL_REVIEW = "needs_manual_review"
    ACCEPTED_RISK = "accepted_risk"
    FIXED = "fixed"
    REOPENED = "reopened"


class FindingSource(str, enum.Enum):
    DAST = "dast"
    API = "api"
    CUSTOM = "custom"
    SAST = "sast"
    SCA = "sca"


class ReportFormat(str, enum.Enum):
    PDF = "pdf"
    HTML = "html"
    CSV = "csv"
    JSON = "json"
