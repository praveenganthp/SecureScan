import json
import os
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional
from uuid import UUID

import redis
from celery import Celery
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.core.database import SessionLocal
from app.models import (
    AuthenticationProfile,
    DiscoveredAsset,
    DiscoveredEndpoint,
    DiscoveredPage,
    Organization,
    Project,
    ScanConfiguration,
    ScanJob,
    ScanLog,
    ScanStage,
    Vulnerability,
)
from app.models.enums import AuthMethod, ScanProfile, ScanStatus
from app.scanners.api_security.scanner import APISecurityScanner
from app.scanners.browser.crawler import PlaywrightCrawler
from app.scanners.custom_checks.scanner import CustomChecksScanner
from app.scanners.interfaces.base import NormalizedFinding, ScanContextData, ScannerLimitation
from app.scanners.zap.adapter import ZapScannerAdapter
from app.security.encryption import decrypt_json
from app.security.redaction import redact_text
from app.security.scope import DEFAULT_DESTRUCTIVE_EXCLUSIONS
from app.security.ssrf import SSRFBlockedError, validate_target_url
from app.services.enterprise_ops_service import notify_critical_findings
from app.services.standards_service import evaluate_and_persist_standards_coverage
from app.services.vulnerability_service import compute_aggregate_risk_score, persist_normalized_findings

settings = get_settings()

celery_app = Celery(
    "securescan_workers",
    broker=settings.CELERY_BROKER_URL,
    backend=settings.CELERY_RESULT_BACKEND,
)
celery_app.conf.update(
    task_serializer="json",
    result_serializer="json",
    accept_content=["json"],
    timezone="UTC",
    enable_utc=True,
    task_track_started=True,
    task_time_limit=14400,
    worker_prefetch_multiplier=1,
)

STAGE_SEQUENCE = [
    "validating_target",
    "initializing",
    "authenticating",
    "discovering",
    "crawling",
    "passive_scanning",
    "active_scanning",
    "analyzing",
    "generating_report",
]


def _publish_event(scan_id: str, payload: Dict[str, Any]) -> None:
    try:
        r = redis.Redis.from_url(settings.REDIS_URL, decode_responses=True)
        r.publish(f"securescan:scan:{scan_id}", json.dumps(payload))
        r.close()
    except Exception:
        pass


def _is_cancelled(db: Session, scan_id: UUID) -> bool:
    try:
        r = redis.Redis.from_url(settings.REDIS_URL, decode_responses=True)
        flag = r.get(f"securescan:cancel:{scan_id}")
        r.close()
        if flag == "1":
            return True
    except Exception:
        pass
    db.expire_all()
    job = db.query(ScanJob.cancellation_requested).filter(ScanJob.id == scan_id).first()
    return bool(job and job[0])


def _set_stage(
    db: Session,
    scan: ScanJob,
    status: ScanStatus,
    stage_name: str,
    progress: int,
    *,
    scanner_name: Optional[str] = None,
    current_url: Optional[str] = None,
) -> None:
    now = datetime.now(timezone.utc)
    # Complete previous running stages
    for st in db.query(ScanStage).filter(ScanStage.scan_id == scan.id, ScanStage.status == "running").all():
        st.status = "completed"
        st.completed_at = now

    stage_row = (
        db.query(ScanStage)
        .filter(ScanStage.scan_id == scan.id, ScanStage.stage_name == stage_name)
        .first()
    )
    if stage_row:
        stage_row.status = "running"
        stage_row.started_at = now

    scan.status = status
    scan.current_stage = stage_name
    scan.progress_percent = progress
    if scanner_name is not None:
        scan.current_scanner = scanner_name
    if current_url is not None:
        scan.current_url = current_url
    db.commit()

    _publish_event(
        str(scan.id),
        {
            "type": "progress",
            "scan_id": str(scan.id),
            "status": status.value,
            "current_stage": stage_name,
            "progress_percent": progress,
            "current_scanner": scan.current_scanner,
            "current_url": scan.current_url,
            "pages_discovered": scan.pages_discovered,
            "pages_crawled": scan.pages_crawled,
            "endpoints_discovered": scan.endpoints_discovered,
            "endpoints_tested": scan.endpoints_tested,
            "passive_alerts_count": scan.passive_alerts_count,
            "active_findings_count": scan.active_findings_count,
        },
    )


def _append_log(db: Session, scan_id: UUID, level: str, stage: str, message: str, known_secrets: List[str]) -> None:
    clean_msg = redact_text(message, known_secrets)
    entry = ScanLog(scan_id=scan_id, level=level, stage=stage, message=clean_msg)
    db.add(entry)
    db.commit()
    _publish_event(
        str(scan_id),
        {
            "type": "log",
            "scan_id": str(scan_id),
            "level": level,
            "stage": stage,
            "message": clean_msg,
            "created_at": datetime.now(timezone.utc).isoformat(),
        },
    )


def execute_scan_job(scan_id_str: str) -> None:
    db = SessionLocal()
    scan_id = UUID(scan_id_str)
    known_secrets: List[str] = []

    try:
        scan = db.query(ScanJob).filter(ScanJob.id == scan_id).first()
        if not scan:
            return
        config = db.query(ScanConfiguration).filter(ScanConfiguration.id == scan.config_id).first()
        project = db.query(Project).filter(Project.id == scan.project_id).first()
        if not config or not project:
            return

        if not config.authorization_confirmed:
            scan.status = ScanStatus.FAILED
            scan.error_message = "Scan aborted: explicit target authorization confirmation is missing."
            db.commit()
            return

        scan.started_at = datetime.now(timezone.utc)
        db.commit()

        # Ensure stages exist
        if not db.query(ScanStage).filter(ScanStage.scan_id == scan.id).first():
            for st_name in STAGE_SEQUENCE:
                db.add(ScanStage(scan_id=scan.id, stage_name=st_name, status="pending"))
            db.commit()

        # Decrypt auth credentials in memory only
        auth_method = AuthMethod.NONE.value
        auth_config: Dict[str, Any] = {}
        auth_secrets: Dict[str, Any] = {}
        if config.auth_profile_id:
            profile = db.query(AuthenticationProfile).filter(AuthenticationProfile.id == config.auth_profile_id).first()
            if profile:
                auth_method = profile.auth_method.value
                auth_config = {
                    "login_url": profile.login_url,
                    "username_selector": profile.username_selector,
                    "password_selector": profile.password_selector,
                    "submit_selector": profile.submit_selector,
                    "success_indicator": profile.success_indicator,
                    "logged_out_indicator": profile.logged_out_indicator,
                    "post_login_url": profile.post_login_url,
                }
                if profile.encrypted_credentials:
                    auth_secrets = decrypt_json(profile.encrypted_credentials)
                    for key in ("password", "cookie_header", "bearer_token"):
                        if auth_secrets.get(key):
                            known_secrets.append(str(auth_secrets[key]))
                    if isinstance(auth_secrets.get("custom_headers"), dict):
                        known_secrets.extend(str(v) for v in auth_secrets["custom_headers"].values() if v)

        # Stage 1: Validating target (SSRF & Scope)
        _set_stage(db, scan, ScanStatus.VALIDATING_TARGET, "validating_target", 5, current_url=config.target_url)
        _append_log(db, scan.id, "INFO", "validating_target", f"Validating target {config.target_url} against SSRF and scope policies", known_secrets)
        try:
            target_info = validate_target_url(
                config.target_url,
                allow_local_override=settings.ALLOW_LOCAL_SCAN_TARGETS,
                allowed_domains=config.approved_domains or None,
            )
        except SSRFBlockedError as exc:
            scan.status = ScanStatus.FAILED
            scan.error_message = f"Target validation failed: {exc}"
            _append_log(db, scan.id, "ERROR", "validating_target", scan.error_message, known_secrets)
            db.commit()
            return

        if _is_cancelled(db, scan.id):
            _mark_cancelled(db, scan, known_secrets)
            return

        # Stage 2: Initializing context
        _set_stage(db, scan, ScanStatus.INITIALIZING, "initializing", 12)
        exclusions = list(dict.fromkeys(list(config.exclude_patterns or []) + DEFAULT_DESTRUCTIVE_EXCLUSIONS))
        approved_domains = list(config.approved_domains or [target_info.hostname])

        ctx = ScanContextData(
            scan_id=str(scan.id),
            target_url=target_info.normalized_url,
            approved_domains=approved_domains,
            include_patterns=list(config.include_patterns or []),
            exclude_patterns=exclusions,
            approved_api_paths=list(config.approved_api_paths or []),
            max_crawl_depth=config.max_crawl_depth,
            max_pages=config.max_pages,
            rate_limit_rps=config.max_requests_per_second,
            duration_limit_seconds=config.scan_duration_limit_seconds,
            allow_active_scanning=bool(
                config.allow_active_scanning
                and config.scan_profile in (ScanProfile.BASELINE, ScanProfile.STANDARD, ScanProfile.COMPREHENSIVE, ScanProfile.API, ScanProfile.CUSTOM)
            ),
            scan_profile=config.scan_profile.value,
            allow_local_targets=settings.ALLOW_LOCAL_SCAN_TARGETS,
            auth_method=auth_method,
            auth_config=auth_config,
            auth_secrets=auth_secrets,
            openapi_spec_url=config.openapi_spec_url,
            openapi_spec_content=config.openapi_spec_content,
            known_secrets=known_secrets,
            log_fn=lambda lvl, stg, msg: _append_log(db, scan.id, lvl, stg, msg, known_secrets),
            is_cancelled_fn=lambda: _is_cancelled(db, scan.id),
        )

        # Stage 3 & 4 & 5: Authenticating, Discovering (OpenAPI), Crawling (Playwright)
        _set_stage(db, scan, ScanStatus.AUTHENTICATING, "authenticating", 20, scanner_name="Playwright Browser Engine")
        api_scanner = APISecurityScanner()
        openapi_endpoints = api_scanner.parse_openapi(ctx)
        if openapi_endpoints:
            ctx.discovered_endpoints.extend(openapi_endpoints)
            _append_log(db, scan.id, "INFO", "discovering", f"Imported {len(openapi_endpoints)} endpoints from OpenAPI specification", known_secrets)

        _set_stage(db, scan, ScanStatus.CRAWLING, "crawling", 35, scanner_name="Playwright Browser Engine")
        crawler = PlaywrightCrawler()

        def _on_crawl_progress(url: str, cr: Any) -> None:
            scan.current_url = url[:1024]
            scan.pages_discovered = cr.pages_discovered
            scan.pages_crawled = cr.pages_crawled
            scan.pages_failed = cr.pages_failed
            scan.pages_skipped = cr.pages_skipped
            scan.endpoints_discovered = len(ctx.discovered_endpoints) + len(cr.endpoints)
            scan.forms_discovered = cr.forms_discovered
            scan.inputs_discovered = cr.inputs_discovered
            db.commit()
            _publish_event(
                str(scan.id),
                {
                    "type": "progress",
                    "scan_id": str(scan.id),
                    "status": scan.status.value,
                    "current_stage": "crawling",
                    "progress_percent": min(55, 35 + int(20 * (cr.pages_crawled / max(config.max_pages, 1)))),
                    "current_url": url,
                    "pages_discovered": cr.pages_discovered,
                    "pages_crawled": cr.pages_crawled,
                    "endpoints_discovered": scan.endpoints_discovered,
                },
            )

        crawl_res = crawler.run(ctx, on_progress=_on_crawl_progress)
        ctx.discovered_pages = crawl_res.pages
        ctx.session_cookies = crawl_res.cookies
        ctx.session_headers = crawl_res.extra_headers

        # Merge XHR/form endpoints with OpenAPI endpoints
        existing_ep_keys = {(e.http_method, e.url) for e in ctx.discovered_endpoints}
        for ep in crawl_res.endpoints:
            if (ep.http_method, ep.url) not in existing_ep_keys:
                existing_ep_keys.add((ep.http_method, ep.url))
                ctx.discovered_endpoints.append(ep)

        scan.auth_verified = crawl_res.auth_verified
        scan.pages_discovered = crawl_res.pages_discovered
        scan.pages_queued = crawl_res.pages_queued
        scan.pages_visited = crawl_res.pages_visited
        scan.pages_crawled = crawl_res.pages_crawled
        scan.pages_failed = crawl_res.pages_failed
        scan.pages_skipped = crawl_res.pages_skipped
        scan.forms_discovered = crawl_res.forms_discovered
        scan.inputs_discovered = crawl_res.inputs_discovered
        scan.endpoints_discovered = len(ctx.discovered_endpoints)
        scan.discovery_coverage_json = {
            "discovered": crawl_res.pages_discovered,
            "queued": crawl_res.pages_queued,
            "visited": crawl_res.pages_visited,
            "crawled": crawl_res.pages_crawled,
            "skipped": crawl_res.pages_skipped,
            "failed": crawl_res.pages_failed,
            "spa_routes": crawl_res.spa_routes_discovered,
            "websockets": crawl_res.websockets_discovered,
            "graphql_operations": crawl_res.graphql_operations_discovered,
            "session_refreshes": crawl_res.session_refreshes,
            "auth_details": crawl_res.auth_details,
        }
        tool_versions: Dict[str, Any] = {"playwright": crawl_res.browser_version}
        limitations: List[Dict[str, Any]] = [
            {"scanner": l.scanner, "reason": l.reason, "impact": l.impact} for l in crawl_res.limitations
        ]

        # Persist discovered pages, endpoints, assets
        for p in ctx.discovered_pages:
            db.add(
                DiscoveredPage(
                    scan_id=scan.id,
                    url=p.url[:2048],
                    normalized_url=p.normalized_url[:2048],
                    status_code=p.status_code,
                    content_type=p.content_type,
                    title=p.title,
                    depth=p.depth,
                    authenticated=p.authenticated,
                    crawl_status=p.crawl_status,
                    tested=p.tested,
                    forms_count=p.forms_count,
                    inputs_count=p.inputs_count,
                    redirect_to=p.redirect_to,
                    error_reason=p.error_reason,
                )
            )
            for s_url in p.script_urls[:20]:
                db.add(DiscoveredAsset(scan_id=scan.id, asset_type="script", url=s_url[:2048], metadata_json={"page": p.normalized_url}))
        for ep in ctx.discovered_endpoints:
            db.add(
                DiscoveredEndpoint(
                    scan_id=scan.id,
                    url=ep.url[:2048],
                    path=ep.path[:1024],
                    http_method=ep.http_method,
                    source=ep.source,
                    parameters=ep.parameters,
                    request_content_type=ep.request_content_type,
                    response_content_type=ep.response_content_type,
                    status_code=ep.status_code,
                    auth_required=ep.auth_required,
                    tested=ep.tested,
                )
            )
        db.commit()

        if _is_cancelled(db, scan.id):
            _mark_cancelled(db, scan, known_secrets)
            return

        all_findings: List[NormalizedFinding] = []

        # Stage 6: Passive Scanning & Custom Checks
        _set_stage(db, scan, ScanStatus.PASSIVE_SCANNING, "passive_scanning", 60, scanner_name="Custom HTTP/TLS & API Analyzers")
        custom_scanner = CustomChecksScanner()
        custom_res = custom_scanner.run(ctx)
        all_findings.extend(custom_res.findings)
        scan.pages_tested = custom_res.pages_tested
        scan.passive_alerts_count = len(custom_res.findings)
        tool_versions["custom_checks"] = custom_res.scanner_version
        limitations.extend({"scanner": l.scanner, "reason": l.reason, "impact": l.impact} for l in custom_res.limitations)

        api_res = api_scanner.run(ctx)
        all_findings.extend(api_res.findings)
        scan.endpoints_tested = api_res.endpoints_tested
        tool_versions["api_security"] = api_res.scanner_version
        limitations.extend({"scanner": l.scanner, "reason": l.reason, "impact": l.impact} for l in api_res.limitations)
        db.commit()

        if _is_cancelled(db, scan.id):
            _mark_cancelled(db, scan, known_secrets)
            return

        # Stage 7: OWASP ZAP (Passive + Explicitly Authorized Active Scanning)
        if config.allow_active_scanning:
            _set_stage(db, scan, ScanStatus.ACTIVE_SCANNING, "active_scanning", 75, scanner_name="OWASP ZAP")
        else:
            _append_log(db, scan.id, "INFO", "passive_scanning", "Running OWASP ZAP in passive/spider mode (active scanning disabled)", known_secrets)

        zap_adapter = ZapScannerAdapter()
        zap_res = zap_adapter.run(ctx)
        all_findings.extend(zap_res.findings)
        if zap_res.scanner_version:
            tool_versions["owasp_zap"] = zap_res.scanner_version
        limitations.extend({"scanner": l.scanner, "reason": l.reason, "impact": l.impact} for l in zap_res.limitations)
        scan.active_findings_count = len([f for f in all_findings if f.scanner_name == "OWASP ZAP" or ctx.allow_active_scanning])
        db.commit()

        if _is_cancelled(db, scan.id):
            _mark_cancelled(db, scan, known_secrets)
            return

        # Stage 8: Analyzing, Deduplicating & Persisting Findings
        _set_stage(db, scan, ScanStatus.ANALYZING, "analyzing", 90, scanner_name="Vulnerability Analysis Engine")
        _append_log(db, scan.id, "INFO", "analyzing", f"Normalizing and deduplicating {len(all_findings)} raw scanner finding(s)", known_secrets)

        # Mark tested pages in DB
        if scan.pages_tested > 0:
            crawled_rows = db.query(DiscoveredPage).filter(DiscoveredPage.scan_id == scan.id, DiscoveredPage.crawl_status == "crawled").limit(scan.pages_tested).all()
            for r in crawled_rows:
                r.tested = True
        if scan.endpoints_tested > 0:
            ep_rows = db.query(DiscoveredEndpoint).filter(DiscoveredEndpoint.scan_id == scan.id).limit(scan.endpoints_tested).all()
            for r in ep_rows:
                r.tested = True
        db.commit()

        persisted_vulns = persist_normalized_findings(
            db,
            project=project,
            scan=scan,
            findings=all_findings,
            known_secrets=known_secrets,
        )

        # Evaluate OWASP ASVS 5.0, WSTG 4.2, and API Security Top 10 coverage
        evaluate_and_persist_standards_coverage(
            db,
            scan=scan,
            config=config,
            findings=persisted_vulns,
            has_two_account_config=bool(auth_secrets.get("secondary_account_headers")),
        )

        # Update discovery vs test coverage summary
        cov = dict(scan.discovery_coverage_json or {})
        cov["tested_pages"] = scan.pages_tested
        cov["tested_endpoints"] = scan.endpoints_tested
        cov["crawl_coverage_pct"] = round(100.0 * scan.pages_crawled / max(scan.pages_discovered, 1), 1)
        cov["test_coverage_pct"] = round(100.0 * scan.pages_tested / max(scan.pages_discovered, 1), 1)
        scan.discovery_coverage_json = cov

        org = db.query(Organization).filter(Organization.id == project.organization_id).first()
        if org:
            notify_critical_findings(db, org=org, scan=scan, findings=persisted_vulns)

        project_vulns = db.query(Vulnerability).filter(Vulnerability.project_id == project.id).all()
        scan.risk_score = compute_aggregate_risk_score(project_vulns)
        scan.tool_versions = tool_versions
        scan.limitations = limitations

        now = datetime.now(timezone.utc)
        project.last_scan_at = now

        # Complete all stages
        for st in db.query(ScanStage).filter(ScanStage.scan_id == scan.id).all():
            if st.status in ("pending", "running"):
                st.status = "completed"
                st.completed_at = st.completed_at or now

        scan.status = ScanStatus.COMPLETED
        scan.current_stage = "completed"
        scan.progress_percent = 100
        scan.completed_at = now
        db.commit()

        _append_log(
            db,
            scan.id,
            "INFO",
            "completed",
            f"Scan completed: {scan.pages_crawled} crawled, {scan.endpoints_tested} endpoints tested, {len(persisted_vulns)} finding(s) recorded.",
            known_secrets,
        )
        _publish_event(
            str(scan.id),
            {
                "type": "completed",
                "scan_id": str(scan.id),
                "status": "completed",
                "progress_percent": 100,
                "risk_score": scan.risk_score,
            },
        )
    except Exception as exc:
        db.rollback()
        scan = db.query(ScanJob).filter(ScanJob.id == scan_id).first()
        if scan:
            scan.status = ScanStatus.FAILED
            scan.error_message = redact_text(str(exc), known_secrets)
            scan.completed_at = datetime.now(timezone.utc)
            db.commit()
            _append_log(db, scan.id, "ERROR", "failed", f"Scan failed: {scan.error_message}", known_secrets)
            _publish_event(str(scan.id), {"type": "failed", "scan_id": str(scan.id), "error": scan.error_message})
    finally:
        db.close()


def _mark_cancelled(db: Session, scan: ScanJob, known_secrets: List[str]) -> None:
    now = datetime.now(timezone.utc)
    scan.status = ScanStatus.CANCELLED
    scan.current_stage = "cancelled"
    scan.completed_at = now
    for st in db.query(ScanStage).filter(ScanStage.scan_id == scan.id, ScanStage.status == "running").all():
        st.status = "cancelled"
        st.completed_at = now
    db.commit()
    _append_log(db, scan.id, "WARNING", "cancelled", "Scan job cancelled by operator", known_secrets)
    _publish_event(str(scan.id), {"type": "cancelled", "scan_id": str(scan.id), "status": "cancelled"})


@celery_app.task(name="securescan.run_scan_task")
def run_scan_task(scan_id_str: str) -> None:
    execute_scan_job(scan_id_str)
