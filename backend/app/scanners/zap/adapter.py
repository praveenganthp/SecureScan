import re
import time
from typing import Any, Dict, List, Optional
from urllib.parse import urlparse

import httpx
import yaml

from app.core.config import get_settings
from app.models.enums import Confidence, FindingSource, Severity, ValidationStatus
from app.scanners.interfaces.base import (
    NormalizedFinding,
    ScanContextData,
    ScannerAdapter,
    ScannerExecutionResult,
    ScannerLimitation,
)
from app.security.redaction import redact_text

ZAP_RISK_MAP = {
    "3": Severity.HIGH,
    "2": Severity.MEDIUM,
    "1": Severity.LOW,
    "0": Severity.INFO,
    "high": Severity.HIGH,
    "medium": Severity.MEDIUM,
    "low": Severity.LOW,
    "informational": Severity.INFO,
}

ZAP_CONFIDENCE_MAP = {
    "3": Confidence.HIGH,
    "2": Confidence.MEDIUM,
    "1": Confidence.LOW,
    "0": Confidence.LOW,
    "high": Confidence.HIGH,
    "medium": Confidence.MEDIUM,
    "low": Confidence.LOW,
    "confirmed": Confidence.HIGH,
}


def _fnmatch_to_regex(pattern: str) -> str:
    escaped = re.escape(pattern.strip())
    return escaped.replace(r"\*", ".*").replace(r"\?", ".")


class ZapScannerAdapter(ScannerAdapter):
    name = "OWASP ZAP"

    def __init__(self, base_url: Optional[str] = None, api_key: Optional[str] = None) -> None:
        settings = get_settings()
        self.base_url = (base_url or settings.ZAP_BASE_URL).rstrip("/")
        self.api_key = api_key if api_key is not None else settings.ZAP_API_KEY
        self.request_timeout = settings.ZAP_REQUEST_TIMEOUT
        self.scan_timeout = settings.ZAP_SCAN_TIMEOUT
        self.enable_ajax_spider = settings.ZAP_ENABLE_AJAX_SPIDER

    def _headers(self) -> Dict[str, str]:
        headers = {"Accept": "application/json"}
        if self.api_key:
            headers["X-ZAP-API-Key"] = self.api_key
        return headers

    def check_health(self) -> Dict[str, Any]:
        try:
            with httpx.Client(headers=self._headers(), timeout=5.0, trust_env=False) as client:
                resp = client.get(f"{self.base_url}/JSON/core/view/version/")
                resp.raise_for_status()
                data = resp.json()
                return {
                    "available": True,
                    "version": data.get("version", "unknown"),
                    "base_url": self.base_url,
                    "api_key_configured": bool(self.api_key),
                }
        except Exception as exc:
            return {
                "available": False,
                "error": str(exc),
                "base_url": self.base_url,
                "api_key_configured": bool(self.api_key),
            }

    def build_automation_plan(self, ctx: ScanContextData) -> str:
        """Generate an official OWASP ZAP Automation Framework YAML plan for reproducibility/CI."""
        parsed = urlparse(ctx.target_url)
        origin = f"{parsed.scheme}://{parsed.netloc}"
        jobs: List[Dict[str, Any]] = [
            {
                "type": "passiveScan-config",
                "parameters": {"maxAlertsPerRule": 20, "scanOnlyInScope": True},
            },
            {
                "type": "spider",
                "parameters": {
                    "context": f"securescan_{ctx.scan_id[:12]}",
                    "url": ctx.target_url,
                    "maxDuration": max(1, ctx.duration_limit_seconds // 120),
                    "maxDepth": ctx.max_crawl_depth,
                    "maxChildren": ctx.max_pages,
                },
            },
        ]
        if self.enable_ajax_spider and ctx.scan_profile in ("standard", "comprehensive", "custom"):
            jobs.append(
                {
                    "type": "spiderAjax",
                    "parameters": {
                        "context": f"securescan_{ctx.scan_id[:12]}",
                        "url": ctx.target_url,
                        "maxDuration": 2,
                        "maxCrawlDepth": ctx.max_crawl_depth,
                        "browserId": "chrome-headless",
                    },
                }
            )
        jobs.append({"type": "passiveScan-wait", "parameters": {"maxDuration": 2}})
        if ctx.allow_active_scanning:
            jobs.append(
                {
                    "type": "activeScan",
                    "parameters": {
                        "context": f"securescan_{ctx.scan_id[:12]}",
                        "maxRuleDurationInMins": 2,
                        "maxScanDurationInMins": max(2, ctx.duration_limit_seconds // 60),
                    },
                }
            )

        plan = {
            "env": {
                "contexts": [
                    {
                        "name": f"securescan_{ctx.scan_id[:12]}",
                        "urls": [origin],
                        "includePaths": [rf"{re.escape(origin)}.*"],
                        "excludePaths": [_fnmatch_to_regex(p) for p in ctx.exclude_patterns],
                    }
                ],
                "parameters": {"failOnError": False, "progressToStdout": False},
            },
            "jobs": jobs,
        }
        return yaml.safe_dump(plan, sort_keys=False)

    def _zap_get(self, client: httpx.Client, path: str, params: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        resp = client.get(f"{self.base_url}{path}", params=params or {})
        resp.raise_for_status()
        return resp.json()

    def run(self, ctx: ScanContextData) -> ScannerExecutionResult:
        t0 = time.monotonic()
        res = ScannerExecutionResult(scanner_name=self.name)
        health = self.check_health()
        if not health["available"]:
            msg = (
                f"OWASP ZAP daemon is not reachable at {self.base_url} ({health.get('error')}). "
                "Start ZAP daemon (or Docker `zap` service) to enable ZAP spider/passive/active scanning."
            )
            ctx.log("WARNING", "passive_scanning", msg)
            res.limitations.append(
                ScannerLimitation(
                    scanner=self.name,
                    reason=msg,
                    impact="OWASP ZAP passive and active scan checks did not execute.",
                )
            )
            res.metadata = {"available": False, "execution_duration_ms": int((time.monotonic() - t0) * 1000)}
            return res

        zap_version = str(health.get("version", "unknown"))
        res.scanner_version = zap_version
        context_name = f"securescan_{ctx.scan_id[:12]}"
        replacer_rules: List[str] = []
        automation_yaml = self.build_automation_plan(ctx)
        spider_pct = 0
        ajax_ran = False
        ascan_pct = 0

        with httpx.Client(headers=self._headers(), timeout=self.request_timeout, trust_env=False) as client:
            try:
                # 1. Create isolated scoped context for this scan
                ctx_resp = self._zap_get(client, "/JSON/context/action/newContext/", {"contextName": context_name})
                context_id = str(ctx_resp.get("contextId", ""))

                parsed_target = urlparse(ctx.target_url)
                origin_regex = rf"{re.escape(parsed_target.scheme)}://{re.escape(parsed_target.netloc)}.*"
                self._zap_get(
                    client,
                    "/JSON/context/action/includeInContext/",
                    {"contextName": context_name, "regex": origin_regex},
                )
                for excl in ctx.exclude_patterns:
                    self._zap_get(
                        client,
                        "/JSON/context/action/excludeFromContext/",
                        {"contextName": context_name, "regex": _fnmatch_to_regex(excl)},
                    )

                # 2. Inject authenticated headers / cookies via ZAP Replacer (removed in finally)
                auth_headers_to_inject: Dict[str, str] = dict(ctx.session_headers)
                if ctx.session_cookies:
                    cookie_str = "; ".join(f"{c['name']}={c['value']}" for c in ctx.session_cookies if "name" in c)
                    if cookie_str:
                        auth_headers_to_inject["Cookie"] = cookie_str

                for idx, (hname, hval) in enumerate(auth_headers_to_inject.items()):
                    rule_desc = f"{context_name}_hdr_{idx}"
                    replacer_rules.append(rule_desc)
                    self._zap_get(
                        client,
                        "/JSON/replacer/action/addRule/",
                        {
                            "description": rule_desc,
                            "enabled": "true",
                            "matchType": "REQ_HEADER",
                            "matchRegex": "false",
                            "matchString": hname,
                            "replacement": hval,
                        },
                    )

                # 3. Seed ZAP site tree with Playwright-discovered URLs
                seed_urls = [ctx.target_url] + [
                    p.normalized_url for p in ctx.discovered_pages if p.crawl_status == "crawled"
                ][:40]
                for su in seed_urls:
                    if ctx.is_cancelled():
                        break
                    try:
                        self._zap_get(client, "/JSON/core/action/accessUrl/", {"url": su, "followRedirects": "true"})
                    except Exception:
                        pass

                # 4. Run ZAP Traditional Spider
                if not ctx.is_cancelled():
                    ctx.log("INFO", "passive_scanning", f"Starting OWASP ZAP Spider (v{zap_version})")
                    spider_resp = self._zap_get(
                        client,
                        "/JSON/spider/action/scan/",
                        {
                            "url": ctx.target_url,
                            "maxChildren": str(ctx.max_pages),
                            "recurse": "true",
                            "contextName": context_name,
                        },
                    )
                    spider_id = str(spider_resp.get("scan", "0"))
                    deadline = time.monotonic() + min(ctx.duration_limit_seconds, self.scan_timeout)
                    while time.monotonic() < deadline:
                        if ctx.is_cancelled():
                            self._zap_get(client, "/JSON/spider/action/stopAllScans/")
                            break
                        st = self._zap_get(client, "/JSON/spider/view/status/", {"scanId": spider_id})
                        spider_pct = int(st.get("status", "100"))
                        if spider_pct >= 100:
                            break
                        time.sleep(1.5)

                # 5. Run ZAP AJAX Spider when enabled for SPA/Comprehensive scans
                if (
                    self.enable_ajax_spider
                    and ctx.scan_profile in ("standard", "comprehensive", "custom")
                    and not ctx.is_cancelled()
                ):
                    try:
                        self._zap_get(
                            client,
                            "/JSON/ajaxSpider/action/scan/",
                            {"url": ctx.target_url, "inScope": "true", "contextName": context_name},
                        )
                        ajax_ran = True
                        ajax_deadline = time.monotonic() + min(60, ctx.duration_limit_seconds // 4)
                        while time.monotonic() < ajax_deadline:
                            if ctx.is_cancelled():
                                self._zap_get(client, "/JSON/ajaxSpider/action/stop/")
                                break
                            astat = self._zap_get(client, "/JSON/ajaxSpider/view/status/")
                            if str(astat.get("status", "")).lower() == "stopped":
                                break
                            time.sleep(2.0)
                        try:
                            self._zap_get(client, "/JSON/ajaxSpider/action/stop/")
                        except Exception:
                            pass
                    except Exception as ajax_exc:
                        res.limitations.append(
                            ScannerLimitation(
                                scanner="OWASP ZAP AJAX Spider",
                                reason=f"AJAX Spider unavailable or did not complete: {ajax_exc}",
                                impact="Continued with Playwright SPA discovery and traditional ZAP spider.",
                            )
                        )

                # 6. Wait for ZAP Passive Scanner queue to drain
                p_deadline = time.monotonic() + 90
                while time.monotonic() < p_deadline and not ctx.is_cancelled():
                    rem = self._zap_get(client, "/JSON/pscan/view/recordsToScan/")
                    if int(rem.get("recordsToScan", "0")) == 0:
                        break
                    time.sleep(1.5)

                # 7. Explicitly approved Active Scan
                if ctx.allow_active_scanning and not ctx.is_cancelled():
                    ctx.log("INFO", "active_scanning", "Starting explicitly authorized OWASP ZAP Active Scan")
                    ascan_resp = self._zap_get(
                        client,
                        "/JSON/ascan/action/scan/",
                        {
                            "url": ctx.target_url,
                            "recurse": "true",
                            "inScopeOnly": "true",
                            "contextId": context_id,
                        },
                    )
                    ascan_id = str(ascan_resp.get("scan", "0"))
                    a_deadline = time.monotonic() + min(ctx.duration_limit_seconds, self.scan_timeout)
                    timed_out = True
                    while time.monotonic() < a_deadline:
                        if ctx.is_cancelled():
                            self._zap_get(client, "/JSON/ascan/action/stopAllScans/")
                            timed_out = False
                            break
                        st = self._zap_get(client, "/JSON/ascan/view/status/", {"scanId": ascan_id})
                        ascan_pct = int(st.get("status", "100"))
                        if ascan_pct >= 100:
                            timed_out = False
                            break
                        time.sleep(2.5)
                    if timed_out:
                        self._zap_get(client, "/JSON/ascan/action/stopAllScans/")
                        res.limitations.append(
                            ScannerLimitation(
                                scanner=self.name,
                                reason="OWASP ZAP Active Scan reached configured timeout and was terminated",
                                impact="Some active scan rules may not have finished across all discovered inputs.",
                            )
                        )

                # 8. Retrieve genuine alerts from ZAP
                origin = f"{parsed_target.scheme}://{parsed_target.netloc}"
                alerts_resp = self._zap_get(
                    client,
                    "/JSON/core/view/alerts/",
                    {"baseurl": origin, "start": "0", "count": "500"},
                )
                for alert in alerts_resp.get("alerts", []):
                    risk_raw = str(alert.get("risk", "0")).lower()
                    conf_raw = str(alert.get("confidence", "1")).lower()
                    severity = ZAP_RISK_MAP.get(risk_raw, Severity.INFO)
                    confidence = ZAP_CONFIDENCE_MAP.get(conf_raw, Confidence.LOW)
                    cwe_raw = str(alert.get("cweid", "")).strip()
                    cwe_id = f"CWE-{cwe_raw}" if cwe_raw and cwe_raw.isdigit() and int(cwe_raw) > 0 else None

                    suggested_status = (
                        ValidationStatus.FALSE_POSITIVE
                        if conf_raw in ("0", "false positive")
                        else (ValidationStatus.CONFIRMED if confidence == Confidence.HIGH else ValidationStatus.POTENTIAL)
                    )
                    res.findings.append(
                        NormalizedFinding(
                            title=str(alert.get("alert") or alert.get("name") or "ZAP Alert"),
                            category="DAST Finding",
                            source_type=FindingSource.DAST,
                            affected_url=str(alert.get("url") or ctx.target_url),
                            http_method=str(alert.get("method") or "GET").upper(),
                            parameter=str(alert.get("param") or "") or None,
                            cwe_id=cwe_id,
                            severity=severity,
                            confidence=confidence,
                            description=str(alert.get("description") or "Detected by OWASP ZAP"),
                            impact=f"Risk classification reported by OWASP ZAP: {alert.get('risk', 'Unknown')}.",
                            remediation=str(alert.get("solution") or "Review and apply vendor-recommended hardening."),
                            references=[r.strip() for r in str(alert.get("reference") or "").splitlines() if r.strip().startswith("http")],
                            scanner_name=self.name,
                            scanner_version=zap_version,
                            poc_details=redact_text(str(alert.get("attack") or ""), ctx.known_secrets) or None,
                            scanner_evidence=redact_text(str(alert.get("evidence") or ""), ctx.known_secrets) or None,
                            suggested_status=suggested_status,
                        )
                    )
            except Exception as exc:
                ctx.log("ERROR", "active_scanning", f"OWASP ZAP execution error: {redact_text(str(exc), ctx.known_secrets)}")
                res.limitations.append(
                    ScannerLimitation(
                        scanner=self.name,
                        reason=f"OWASP ZAP API error: {redact_text(str(exc), ctx.known_secrets)}",
                        impact="ZAP scanning ended prematurely.",
                    )
                )
            finally:
                for rule_desc in replacer_rules:
                    try:
                        self._zap_get(client, "/JSON/replacer/action/removeRule/", {"description": rule_desc})
                    except Exception:
                        pass
                try:
                    self._zap_get(client, "/JSON/context/action/removeContext/", {"contextName": context_name})
                except Exception:
                    pass

        res.metadata = {
            "available": True,
            "version": zap_version,
            "spider_progress": spider_pct,
            "ajax_spider_executed": ajax_ran,
            "active_scan_progress": ascan_pct,
            "alerts_retrieved": len(res.findings),
            "execution_duration_ms": int((time.monotonic() - t0) * 1000),
            "automation_plan_yaml": automation_yaml,
        }
        return res
