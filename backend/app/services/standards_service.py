from typing import Any, Dict, List
from urllib.parse import urlparse

from sqlalchemy.orm import Session

from app.models import ScanConfiguration, ScanJob, StandardCoverageRecord, Vulnerability
from app.models.enums import ValidationStatus

# Versioned requirements catalog across OWASP ASVS 5.0, OWASP WSTG 4.2, and OWASP API Security Top 10 (2023)
STANDARDS_CATALOG: List[Dict[str, Any]] = [
    {
        "requirement_id": "ASVS-5.0-V3.4.1",
        "standard_name": "OWASP ASVS",
        "standard_version": "5.0",
        "description": "Verify that cookie-based session tokens have the 'Secure' attribute set when transmitted over HTTPS and 'HttpOnly' / 'SameSite' attributes configured.",
        "applicable_test": "CustomChecksScanner Cookie Security Attribute Check",
        "match_cwes": {"CWE-614", "CWE-1004"},
        "requires_http": True,
    },
    {
        "requirement_id": "ASVS-5.0-V4.2.1",
        "standard_name": "OWASP ASVS",
        "standard_version": "5.0",
        "description": "Verify that sensitive data and APIs are protected against Broken Object Level Authorization (IDOR) via ownership enforcement.",
        "applicable_test": "APISecurityScanner Two-Account Authorization Check",
        "match_cwes": {"CWE-639"},
        "requires_two_account": True,
    },
    {
        "requirement_id": "ASVS-5.0-V5.3.3",
        "standard_name": "OWASP ASVS",
        "standard_version": "5.0",
        "description": "Verify that context-aware output encoding protects against Cross-Site Scripting (XSS).",
        "applicable_test": "Active Reflection Probe & OWASP ZAP Active Scan",
        "match_cwes": {"CWE-79"},
        "requires_active": True,
    },
    {
        "requirement_id": "ASVS-5.0-V9.1.1",
        "standard_name": "OWASP ASVS",
        "standard_version": "5.0",
        "description": "Verify that TLS is used for all client connectivity and deprecated TLS versions are disabled.",
        "applicable_test": "CustomChecksScanner TLS & HSTS Verification",
        "match_cwes": {"CWE-319", "CWE-326", "CWE-295"},
        "requires_https": True,
    },
    {
        "requirement_id": "ASVS-5.0-V14.4.3",
        "standard_name": "OWASP ASVS",
        "standard_version": "5.0",
        "description": "Verify that Content-Security-Policy (CSP), X-Content-Type-Options, and anti-clickjacking headers are present.",
        "applicable_test": "CustomChecksScanner HTTP Security Headers Audit",
        "match_cwes": {"CWE-693", "CWE-1021", "CWE-16"},
        "requires_http": True,
    },
    {
        "requirement_id": "WSTG-CONF-07",
        "standard_name": "OWASP WSTG",
        "standard_version": "4.2",
        "description": "Test HTTP Strict Transport Security and browser security headers configuration.",
        "applicable_test": "CustomChecksScanner Security Headers & HSTS Check",
        "match_cwes": {"CWE-693", "CWE-319", "CWE-16"},
        "requires_http": True,
    },
    {
        "requirement_id": "WSTG-CLNT-04",
        "standard_name": "OWASP WSTG",
        "standard_version": "4.2",
        "description": "Test for Client-side URL Redirect (Open Redirect) weaknesses.",
        "applicable_test": "CustomChecksScanner Open Redirect Location Probe",
        "match_cwes": {"CWE-601"},
        "requires_http": True,
    },
    {
        "requirement_id": "WSTG-CLNT-07",
        "standard_name": "OWASP WSTG",
        "standard_version": "4.2",
        "description": "Test Cross-Origin Resource Sharing (CORS) policy for arbitrary origin reflection with credentials.",
        "applicable_test": "APISecurityScanner CORS Origin Reflection Check",
        "match_cwes": {"CWE-942"},
        "requires_api": True,
    },
    {
        "requirement_id": "WSTG-INFO-02",
        "standard_name": "OWASP WSTG",
        "standard_version": "4.2",
        "description": "Fingerprint web server and framework version banners / sensitive metadata exposure.",
        "applicable_test": "CustomChecksScanner Banner & Sensitive Path Exposure Check",
        "match_cwes": {"CWE-200", "CWE-538"},
        "requires_http": True,
    },
    {
        "requirement_id": "API1:2023",
        "standard_name": "OWASP API Security Top 10",
        "standard_version": "2023",
        "description": "Broken Object Level Authorization — verify object access is bound to the authenticated principal.",
        "applicable_test": "APISecurityScanner Multi-Account BOLA Assessment",
        "match_cwes": {"CWE-639"},
        "requires_two_account": True,
    },
    {
        "requirement_id": "API2:2023",
        "standard_name": "OWASP API Security Top 10",
        "standard_version": "2023",
        "description": "Broken Authentication — verify protected endpoints require credentials and JWTs enforce expiration and valid signatures.",
        "applicable_test": "APISecurityScanner Unauthenticated Replay & JWT Inspection",
        "match_cwes": {"CWE-306", "CWE-347", "CWE-613"},
        "requires_api": True,
    },
    {
        "requirement_id": "API4:2023",
        "standard_name": "OWASP API Security Top 10",
        "standard_version": "2023",
        "description": "Unrestricted Resource Consumption — check API endpoints for rate-limiting headers and policies.",
        "applicable_test": "APISecurityScanner Rate-Limit Header Inspection",
        "match_cwes": {"CWE-770"},
        "requires_api": True,
    },
    {
        "requirement_id": "API8:2023",
        "standard_name": "OWASP API Security Top 10",
        "standard_version": "2023",
        "description": "Security Misconfiguration — verify CORS, HTTP methods (TRACE), GraphQL introspection, and error handling.",
        "applicable_test": "APISecurityScanner CORS, TRACE, GraphQL & Stack-Trace Audit",
        "match_cwes": {"CWE-942", "CWE-209", "CWE-16", "CWE-20"},
        "requires_api": True,
    },
]


def evaluate_and_persist_standards_coverage(
    db: Session,
    *,
    scan: ScanJob,
    config: ScanConfiguration,
    findings: List[Vulnerability],
    has_two_account_config: bool,
) -> List[StandardCoverageRecord]:
    """
    Evaluate OWASP ASVS 5.0, WSTG 4.2, and API Security Top 10 (2023) requirements
    honestly based on tests actually executed and findings observed.
    """
    db.query(StandardCoverageRecord).filter(StandardCoverageRecord.scan_id == scan.id).delete()

    is_https = urlparse(scan.target_url).scheme == "https"
    open_findings = [
        f for f in findings if f.validation_status not in (ValidationStatus.FALSE_POSITIVE, ValidationStatus.FIXED)
    ]

    records: List[StandardCoverageRecord] = []
    for req in STANDARDS_CATALOG:
        matched = [f for f in open_findings if (f.cwe_id or "").upper() in req["match_cwes"]]

        # Determine honest execution status
        if req.get("requires_https") and not is_https:
            status = "not_applicable"
            evidence = f"Target scheme is {urlparse(scan.target_url).scheme}; HTTPS-specific checks do not apply."
            result = "Not Applicable (HTTP target)"
        elif req.get("requires_active") and not config.allow_active_scanning:
            status = "not_tested"
            evidence = "Active scanning was disabled for this scan profile."
            result = "Not Tested"
        elif req.get("requires_api") and scan.endpoints_tested == 0:
            status = "not_tested"
            evidence = "No API endpoints were tested in this scan."
            result = "Not Tested"
        elif req.get("requires_two_account") and not has_two_account_config:
            if matched:
                status = "failed"
                evidence = ", ".join(f"{m.finding_key} ({m.title})" for m in matched[:3])
                result = f"{len(matched)} finding(s) recorded"
            else:
                status = "needs_manual_review"
                evidence = "Secondary test account was not configured; automated two-account BOLA verification requires two authorized accounts."
                result = "Needs Manual Review"
        elif matched:
            has_unconfirmed = all(
                m.validation_status in (ValidationStatus.POTENTIAL, ValidationStatus.NEEDS_MANUAL_REVIEW)
                for m in matched
            )
            status = "needs_manual_review" if has_unconfirmed else "failed"
            evidence = "; ".join(f"{m.finding_key}: {m.title} ({m.affected_url})" for m in matched[:3])
            result = f"{len(matched)} finding(s) matched"
        else:
            status = "passed"
            evidence = f"Executed {req['applicable_test']} across {scan.pages_tested} page(s) and {scan.endpoints_tested} endpoint(s) with zero matching open findings."
            result = "Automated check passed (not formal compliance certification)"

        rec = StandardCoverageRecord(
            scan_id=scan.id,
            organization_id=scan.organization_id,
            project_id=scan.project_id,
            requirement_id=req["requirement_id"],
            standard_name=req["standard_name"],
            standard_version=req["standard_version"],
            description=req["description"],
            applicable_test=req["applicable_test"],
            execution_status=status,
            evidence=evidence,
            result=result,
        )
        db.add(rec)
        records.append(rec)

    db.commit()
    return records
