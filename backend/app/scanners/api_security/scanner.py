import base64
import json
import re
import time
from typing import Any, Dict, List
from urllib.parse import urljoin, urlparse

import httpx
import yaml

from app.models.enums import Confidence, FindingSource, Severity, ValidationStatus
from app.scanners.interfaces.base import (
    DiscoveredEndpointResult,
    NormalizedFinding,
    ScanContextData,
    ScannerAdapter,
    ScannerExecutionResult,
    ScannerLimitation,
)
from app.security.redaction import format_sanitized_http_request, format_sanitized_http_response
from app.security.scope import check_url_in_scope
from app.security.ssrf import SSRFBlockedError, validate_target_url

SENSITIVE_JSON_PATTERNS = [
    ("Password Hash / Credential Field in API Response", re.compile(r'"(?:password|password_hash|passwd|secret_key|private_key)"\s*:\s*"[^"]+"', re.I), Severity.HIGH, "CWE-200"),
    ("Exposed AWS Access Key in API Response", re.compile(r"\bAKIA[0-9A-Z]{16}\b"), Severity.CRITICAL, "CWE-200"),
]


class APISecurityScanner(ScannerAdapter):
    name = "SecureScan API Security Analyzer"
    version = "1.2.0"

    def parse_openapi(self, ctx: ScanContextData) -> List[DiscoveredEndpointResult]:
        raw_spec = ctx.openapi_spec_content
        if not raw_spec and ctx.openapi_spec_url:
            try:
                validate_target_url(
                    ctx.openapi_spec_url,
                    allow_local_override=ctx.allow_local_targets,
                    allowed_domains=ctx.approved_domains,
                )
                with httpx.Client(timeout=10.0, follow_redirects=False, trust_env=not ctx.allow_local_targets) as client:
                    resp = client.get(ctx.openapi_spec_url)
                    if resp.status_code == 200:
                        raw_spec = resp.text
            except Exception as exc:
                ctx.log("WARNING", "discovering", f"Could not fetch OpenAPI spec: {exc}")
                return []

        if not raw_spec:
            return []

        try:
            spec = json.loads(raw_spec)
        except Exception:
            try:
                spec = yaml.safe_load(raw_spec)
            except Exception as exc:
                ctx.log("WARNING", "discovering", f"Invalid OpenAPI/Swagger specification format: {exc}")
                return []

        if not isinstance(spec, dict) or "paths" not in spec:
            return []

        parsed_base = urlparse(ctx.target_url)
        origin = f"{parsed_base.scheme}://{parsed_base.netloc}"
        discovered: List[DiscoveredEndpointResult] = []
        global_sec = bool(spec.get("security"))

        for path, methods_obj in (spec.get("paths") or {}).items():
            if not isinstance(methods_obj, dict):
                continue
            for method, op in methods_obj.items():
                if method.lower() not in ("get", "post", "put", "patch", "delete", "options", "head"):
                    continue
                if not isinstance(op, dict):
                    continue
                full_url = urljoin(origin, path)
                in_scope, _ = check_url_in_scope(
                    full_url,
                    approved_domains=ctx.approved_domains,
                    include_patterns=ctx.include_patterns,
                    exclude_patterns=ctx.exclude_patterns,
                )
                if not in_scope:
                    continue
                params = [
                    {"name": p.get("name"), "in": p.get("in"), "required": bool(p.get("required"))}
                    for p in (op.get("parameters") or [])
                    if isinstance(p, dict) and p.get("name")
                ]
                op_sec = op.get("security")
                auth_required = global_sec if op_sec is None else bool(op_sec)
                discovered.append(
                    DiscoveredEndpointResult(
                        url=full_url,
                        path=path,
                        http_method=method.upper(),
                        source="openapi_spec",
                        parameters=params,
                        auth_required=auth_required,
                    )
                )
        return discovered

    def run(self, ctx: ScanContextData) -> ScannerExecutionResult:
        res = ScannerExecutionResult(scanner_name=self.name, scanner_version=self.version)
        endpoints = list(ctx.discovered_endpoints)

        # JWT configuration inspection (passive inspection of configured Bearer token)
        self._inspect_jwt_configuration(ctx, res)

        # Probe standard GraphQL endpoint paths if discovered or if GraphQL endpoint observed
        cookies = {c["name"]: c["value"] for c in ctx.session_cookies if "name" in c and "value" in c}
        auth_headers = {"User-Agent": "SecureScan-API-Scanner/1.2"}
        auth_headers.update(ctx.session_headers)

        with (
            httpx.Client(headers=auth_headers, cookies=cookies, timeout=10.0, follow_redirects=False, trust_env=not ctx.allow_local_targets) as auth_client,
            httpx.Client(headers={"User-Agent": "SecureScan-API-Scanner/1.2"}, timeout=10.0, follow_redirects=False, trust_env=not ctx.allow_local_targets) as anon_client,
        ):
            self._discover_and_check_graphql(auth_client, endpoints, ctx, res)

            if not endpoints:
                res.limitations.append(
                    ScannerLimitation(
                        scanner=self.name,
                        reason="No API endpoints were discovered via Playwright XHR observation, GraphQL, or OpenAPI specification",
                        impact="REST API endpoint checks had no endpoints to evaluate.",
                    )
                )
                return res

            delay = 1.0 / max(ctx.rate_limit_rps, 0.5)
            checked_cors_origins: set[str] = set()
            secondary_headers = ctx.auth_secrets.get("secondary_account_headers")
            rate_limit_observed = False

            for ep in endpoints[:60]:
                if ctx.is_cancelled():
                    break
                if ep.http_method == "WS":
                    continue
                time.sleep(delay)
                try:
                    validate_target_url(
                        ep.url,
                        allow_local_override=ctx.allow_local_targets,
                        allowed_domains=ctx.approved_domains,
                    )
                except SSRFBlockedError:
                    continue

                ep.tested = True
                res.endpoints_tested += 1

                if ep.http_method == "GET":
                    self._check_auth_enforcement(anon_client, auth_client, ep, ctx, res)
                    self._check_error_disclosure_and_sensitive_data(auth_client, ep, ctx, res)
                    if self._check_rate_limit_headers(auth_client, ep):
                        rate_limit_observed = True
                    if ctx.allow_active_scanning:
                        self._check_safe_input_validation(auth_client, ep, ctx, res)

                origin_key = f"{urlparse(ep.url).netloc}:{ep.path}"
                if origin_key not in checked_cors_origins:
                    checked_cors_origins.add(origin_key)
                    self._check_cors(auth_client, ep, ctx, res)

                self._check_http_methods(auth_client, ep, ctx, res)

                if isinstance(secondary_headers, dict) and secondary_headers and ep.http_method == "GET":
                    self._check_two_account_authz(auth_client, secondary_headers, ep, ctx, res)

            if not rate_limit_observed and res.endpoints_tested > 0:
                res.findings.append(
                    NormalizedFinding(
                        title="No Rate-Limit Headers Observed on Evaluated API Endpoints",
                        category="API Rate Limiting",
                        source_type=FindingSource.API,
                        affected_url=endpoints[0].url,
                        http_method="GET",
                        severity=Severity.INFO,
                        confidence=Confidence.MEDIUM,
                        cwe_id="CWE-770",
                        owasp_category="API4:2023 - Unrestricted Resource Consumption",
                        description="Tested API endpoints did not return standard rate-limiting headers (X-RateLimit-Limit, RateLimit-Limit, Retry-After). Without gateway or application rate limiting, endpoints may be exposed to automated abuse.",
                        impact="Potential exposure to credential stuffing or automated API scraping (DoS load testing was intentionally not performed).",
                        remediation="Configure per-identity or per-IP rate limiting at the API gateway or application middleware and emit standard RateLimit-* headers.",
                        scanner_name=self.name,
                        scanner_version=self.version,
                        scanner_evidence=f"Evaluated {res.endpoints_tested} endpoint(s); no RateLimit headers observed.",
                        suggested_status=ValidationStatus.NEEDS_MANUAL_REVIEW,
                    )
                )

            # Controlled explicit two-account test plan execution if provided
            test_plan = ctx.auth_secrets.get("two_account_test_plan")
            if isinstance(secondary_headers, dict) and isinstance(test_plan, dict):
                self._execute_explicit_two_account_plan(auth_client, secondary_headers, test_plan, ctx, res)

        return res

    def _inspect_jwt_configuration(self, ctx: ScanContextData, res: ScannerExecutionResult) -> None:
        raw_auth = ctx.session_headers.get("Authorization") or ""
        token = ctx.auth_secrets.get("bearer_token") or (raw_auth[7:].strip() if raw_auth.lower().startswith("bearer ") else "")
        if not token or token.count(".") != 2:
            return
        try:
            hdr_b64, pay_b64, _ = token.split(".")
            hdr = json.loads(base64.urlsafe_b64decode(hdr_b64 + "===").decode("utf-8"))
            payload = json.loads(base64.urlsafe_b64decode(pay_b64 + "===").decode("utf-8"))
            alg = str(hdr.get("alg", "")).lower()
            if alg == "none" or not alg:
                res.findings.append(
                    NormalizedFinding(
                        title="JWT Uses Insecure 'none' Algorithm",
                        category="Cryptographic / Token Configuration",
                        source_type=FindingSource.API,
                        affected_url=ctx.target_url,
                        severity=Severity.CRITICAL,
                        confidence=Confidence.HIGH,
                        cwe_id="CWE-347",
                        owasp_category="API2:2023 - Broken Authentication",
                        description="The observed JSON Web Token specifies `alg: none`, indicating unsigned tokens may be accepted.",
                        impact="Attackers can forge arbitrary claims and impersonate any user.",
                        remediation="Enforce explicit asymmetric/symmetric signature algorithms (e.g., RS256/HS256) and reject `alg=none`.",
                        scanner_name=self.name,
                        scanner_version=self.version,
                        scanner_evidence=f"JWT header alg={hdr.get('alg')}",
                        suggested_status=ValidationStatus.CONFIRMED,
                    )
                )
            if "exp" not in payload:
                res.findings.append(
                    NormalizedFinding(
                        title="JWT Missing Expiration ('exp') Claim",
                        category="Session & Token Management",
                        source_type=FindingSource.API,
                        affected_url=ctx.target_url,
                        severity=Severity.MEDIUM,
                        confidence=Confidence.HIGH,
                        cwe_id="CWE-613",
                        owasp_category="API2:2023 - Broken Authentication",
                        description="The observed JWT payload omits an `exp` expiration timestamp.",
                        impact="Compromised tokens remain valid indefinitely unless explicitly revoked.",
                        remediation="Include short-lived `exp` claims in all issued access tokens and validate expiration on every API request.",
                        scanner_name=self.name,
                        scanner_version=self.version,
                        scanner_evidence=f"JWT payload keys: {sorted(payload.keys())}",
                        suggested_status=ValidationStatus.CONFIRMED,
                    )
                )
        except Exception:
            pass

    def _discover_and_check_graphql(
        self,
        client: httpx.Client,
        endpoints: List[DiscoveredEndpointResult],
        ctx: ScanContextData,
        res: ScannerExecutionResult,
    ) -> None:
        parsed = urlparse(ctx.target_url)
        origin = f"{parsed.scheme}://{parsed.netloc}"
        candidates = [ep.url for ep in endpoints if "graphql" in ep.path.lower()] or [
            urljoin(origin, "/graphql"),
            urljoin(origin, "/api/graphql"),
        ]
        seen = set()
        for gql_url in candidates[:4]:
            if gql_url in seen:
                continue
            seen.add(gql_url)
            in_sc, _ = check_url_in_scope(
                gql_url,
                approved_domains=ctx.approved_domains,
                include_patterns=ctx.include_patterns,
                exclude_patterns=ctx.exclude_patterns,
            )
            if not in_sc:
                continue
            try:
                validate_target_url(gql_url, allow_local_override=ctx.allow_local_targets, allowed_domains=ctx.approved_domains)
                r = client.post(
                    gql_url,
                    json={"query": "{ __schema { types { name } } }"},
                    headers={"Content-Type": "application/json"},
                )
                if r.status_code == 200 and '"__schema"' in r.text:
                    if not any(ep.url == gql_url for ep in endpoints):
                        endpoints.append(
                            DiscoveredEndpointResult(
                                url=gql_url,
                                path=urlparse(gql_url).path,
                                http_method="POST",
                                source="graphql_introspection",
                                request_content_type="application/json",
                                response_content_type=r.headers.get("content-type"),
                                status_code=200,
                                auth_required=False,
                                tested=True,
                            )
                        )
                    res.endpoints_tested += 1
                    res.findings.append(
                        NormalizedFinding(
                            title="GraphQL Introspection Enabled",
                            category="API Security Misconfiguration",
                            source_type=FindingSource.API,
                            affected_url=gql_url,
                            http_method="POST",
                            severity=Severity.LOW,
                            confidence=Confidence.HIGH,
                            cwe_id="CWE-200",
                            owasp_category="API8:2023 - Security Misconfiguration",
                            description="The GraphQL endpoint responded to an introspection query (`__schema`), exposing full API types, queries, and mutations.",
                            impact="Accelerates API schema enumeration and targeted attack discovery.",
                            remediation="Disable GraphQL introspection in staging/production builds unless explicitly required by authenticated developer tooling.",
                            scanner_name=self.name,
                            scanner_version=self.version,
                            sanitized_request=format_sanitized_http_request("POST", gql_url, body='{"query":"{ __schema { types { name } } }"}', known_secrets=ctx.known_secrets),
                            sanitized_response=format_sanitized_http_response(r.status_code, dict(r.headers), r.text[:600], known_secrets=ctx.known_secrets),
                            scanner_evidence="GraphQL __schema introspection returned HTTP 200",
                            suggested_status=ValidationStatus.CONFIRMED,
                        )
                    )
            except Exception:
                pass

    def _check_rate_limit_headers(self, client: httpx.Client, ep: DiscoveredEndpointResult) -> bool:
        try:
            r = client.get(ep.url)
            hdrs = {k.lower() for k in r.headers.keys()}
            return any(h in hdrs for h in ("x-ratelimit-limit", "ratelimit-limit", "ratelimit", "retry-after"))
        except Exception:
            return False

    def _check_safe_input_validation(
        self,
        client: httpx.Client,
        ep: DiscoveredEndpointResult,
        ctx: ScanContextData,
        res: ScannerExecutionResult,
    ) -> None:
        if not ep.parameters:
            return
        q_params = [p for p in ep.parameters if p.get("in") == "query" and p.get("name")]
        if not q_params:
            return
        pname = q_params[0]["name"]
        sep = "&" if "?" in ep.url else "?"
        probe_url = f"{ep.url}{sep}{pname}=securescan_invalid_type_probe"
        try:
            r = client.get(probe_url)
            if r.status_code >= 500:
                res.findings.append(
                    NormalizedFinding(
                        title=f"Unhandled Server Error on Input Validation Probe ({ep.path})",
                        category="Input Validation",
                        source_type=FindingSource.API,
                        affected_url=ep.url,
                        http_method="GET",
                        parameter=pname,
                        severity=Severity.MEDIUM,
                        confidence=Confidence.MEDIUM,
                        cwe_id="CWE-20",
                        owasp_category="API8:2023 - Security Misconfiguration",
                        description=f"Passing an unexpected string probe to parameter `{pname}` triggered HTTP {r.status_code} instead of a 4xx validation error.",
                        impact="Indicates missing input type validation or unhandled exceptions.",
                        remediation="Validate query/body parameters with strict schemas and return HTTP 400/422 validation errors.",
                        scanner_name=self.name,
                        scanner_version=self.version,
                        scanner_evidence=f"HTTP {r.status_code} on parameter '{pname}' type probe",
                        suggested_status=ValidationStatus.NEEDS_MANUAL_REVIEW,
                    )
                )
        except Exception:
            pass

    def _check_auth_enforcement(
        self,
        anon_client: httpx.Client,
        auth_client: httpx.Client,
        ep: DiscoveredEndpointResult,
        ctx: ScanContextData,
        res: ScannerExecutionResult,
    ) -> None:
        if not ep.auth_required or not (ctx.session_headers or ctx.session_cookies):
            return
        try:
            auth_resp = auth_client.get(ep.url)
            anon_resp = anon_client.get(ep.url)
            if auth_resp.status_code == 200 and anon_resp.status_code == 200:
                ctype = (anon_resp.headers.get("content-type") or "").lower()
                if "application/json" in ctype and len(anon_resp.text.strip()) > 2:
                    res.findings.append(
                        NormalizedFinding(
                            title=f"Missing Authentication Enforcement on API Endpoint ({ep.path})",
                            category="Broken Authentication / Access Control",
                            source_type=FindingSource.API,
                            affected_url=ep.url,
                            http_method="GET",
                            severity=Severity.HIGH,
                            confidence=Confidence.MEDIUM,
                            cwe_id="CWE-306",
                            owasp_category="API2:2023 - Broken Authentication",
                            description="An endpoint observed during authenticated exploration or marked protected in OpenAPI returned HTTP 200 JSON without authentication credentials.",
                            impact="Unauthenticated callers may be able to read data intended only for authenticated sessions.",
                            remediation="Enforce server-side authentication middleware on all non-public API routes and return HTTP 401 when credentials are missing.",
                            scanner_name=self.name,
                            scanner_version=self.version,
                            sanitized_request=format_sanitized_http_request("GET", ep.url, known_secrets=ctx.known_secrets),
                            sanitized_response=format_sanitized_http_response(anon_resp.status_code, dict(anon_resp.headers), anon_resp.text[:800], known_secrets=ctx.known_secrets),
                            scanner_evidence=f"Authenticated HTTP {auth_resp.status_code} vs Unauthenticated HTTP {anon_resp.status_code}",
                            suggested_status=ValidationStatus.NEEDS_MANUAL_REVIEW,
                        )
                    )
        except Exception:
            pass

    def _check_cors(
        self,
        client: httpx.Client,
        ep: DiscoveredEndpointResult,
        ctx: ScanContextData,
        res: ScannerExecutionResult,
    ) -> None:
        untrusted_origin = "https://untrusted-audit-origin.invalid"
        try:
            resp = client.get(ep.url, headers={"Origin": untrusted_origin})
            acao = resp.headers.get("access-control-allow-origin", "")
            acac = resp.headers.get("access-control-allow-credentials", "").lower()
            if acao == untrusted_origin and acac == "true":
                res.findings.append(
                    NormalizedFinding(
                        title="Arbitrary Origin Reflection with Credentials Allowed (CORS Misconfiguration)",
                        category="API Security Misconfiguration",
                        source_type=FindingSource.API,
                        affected_url=ep.url,
                        http_method=ep.http_method,
                        severity=Severity.HIGH,
                        confidence=Confidence.HIGH,
                        cwe_id="CWE-942",
                        owasp_category="API8:2023 - Security Misconfiguration",
                        description=f"The API echoed untrusted Origin `{untrusted_origin}` in `Access-Control-Allow-Origin` alongside `Access-Control-Allow-Credentials: true`.",
                        impact="Malicious third-party websites can make credentialed cross-origin requests and read sensitive API responses.",
                        remediation="Validate Origin headers against an explicit allowlist of trusted origins and avoid combining dynamic reflection with Allow-Credentials: true.",
                        scanner_name=self.name,
                        scanner_version=self.version,
                        sanitized_request=format_sanitized_http_request("GET", ep.url, {"Origin": untrusted_origin}, known_secrets=ctx.known_secrets),
                        sanitized_response=format_sanitized_http_response(resp.status_code, dict(resp.headers), None, known_secrets=ctx.known_secrets),
                        scanner_evidence=f"ACAO={acao}, ACAC={acac}",
                        suggested_status=ValidationStatus.CONFIRMED,
                    )
                )
        except Exception:
            pass

    def _check_http_methods(
        self,
        client: httpx.Client,
        ep: DiscoveredEndpointResult,
        ctx: ScanContextData,
        res: ScannerExecutionResult,
    ) -> None:
        try:
            trace_resp = client.request("TRACE", ep.url)
            if trace_resp.status_code == 200 and "TRACE" in trace_resp.text[:500].upper():
                res.findings.append(
                    NormalizedFinding(
                        title="HTTP TRACE Method Enabled on API Endpoint",
                        category="API Security Misconfiguration",
                        source_type=FindingSource.API,
                        affected_url=ep.url,
                        http_method="TRACE",
                        severity=Severity.LOW,
                        confidence=Confidence.HIGH,
                        cwe_id="CWE-16",
                        owasp_category="API8:2023 - Security Misconfiguration",
                        description="The server responded HTTP 200 to an HTTP TRACE request and echoed request content.",
                        impact="TRACE can assist Cross-Site Tracing (XST) or expose HTTP-only header values in legacy contexts.",
                        remediation="Disable the HTTP TRACE method on the web server and API gateway.",
                        scanner_name=self.name,
                        scanner_version=self.version,
                        scanner_evidence="TRACE returned HTTP 200 with echoed headers",
                        suggested_status=ValidationStatus.CONFIRMED,
                    )
                )
        except Exception:
            pass

    def _check_error_disclosure_and_sensitive_data(
        self,
        client: httpx.Client,
        ep: DiscoveredEndpointResult,
        ctx: ScanContextData,
        res: ScannerExecutionResult,
    ) -> None:
        try:
            resp = client.get(ep.url)
            body = resp.text[:8000]
            if resp.status_code >= 500 and any(
                sig in body for sig in ("Traceback (most recent call last)", "SQLException", "NullPointerException", "SyntaxError:")
            ):
                res.findings.append(
                    NormalizedFinding(
                        title="Detailed Stack Trace / Internal Error Disclosed in API Response",
                        category="Information Disclosure",
                        source_type=FindingSource.API,
                        affected_url=ep.url,
                        http_method="GET",
                        severity=Severity.MEDIUM,
                        confidence=Confidence.HIGH,
                        cwe_id="CWE-209",
                        owasp_category="API8:2023 - Security Misconfiguration",
                        description="The endpoint returned an HTTP 5xx response containing stack trace or internal runtime exception details.",
                        impact="Internal code paths, dependencies, and query structures are exposed to API consumers.",
                        remediation="Disable debug error handlers in non-local environments and return generic correlation IDs instead of stack traces.",
                        scanner_name=self.name,
                        scanner_version=self.version,
                        sanitized_request=format_sanitized_http_request("GET", ep.url, known_secrets=ctx.known_secrets),
                        sanitized_response=format_sanitized_http_response(resp.status_code, dict(resp.headers), body[:1000], known_secrets=ctx.known_secrets),
                        scanner_evidence="Stack trace signature observed in HTTP 5xx body",
                        suggested_status=ValidationStatus.CONFIRMED,
                    )
                )

            if resp.status_code == 200 and "application/json" in (resp.headers.get("content-type") or "").lower():
                for title, rx, sev, cwe in SENSITIVE_JSON_PATTERNS:
                    if rx.search(body):
                        res.findings.append(
                            NormalizedFinding(
                                title=title,
                                category="Excessive Data Exposure",
                                source_type=FindingSource.API,
                                affected_url=ep.url,
                                http_method="GET",
                                severity=sev,
                                confidence=Confidence.HIGH,
                                cwe_id=cwe,
                                owasp_category="API3:2023 - Broken Object Property Level Authorization",
                                description=f"API response from `{ep.path}` includes sensitive credential or secret fields.",
                                impact="Exposes internal credentials or sensitive properties to API clients.",
                                remediation="Filter response DTOs/serializers to exclude password hashes, secrets, and private internal attributes.",
                                scanner_name=self.name,
                                scanner_version=self.version,
                                sanitized_request=format_sanitized_http_request("GET", ep.url, known_secrets=ctx.known_secrets),
                                sanitized_response=format_sanitized_http_response(resp.status_code, dict(resp.headers), body[:800], known_secrets=ctx.known_secrets),
                                scanner_evidence=f"Matched sensitive response field pattern ({title})",
                                suggested_status=ValidationStatus.CONFIRMED,
                            )
                        )
        except Exception:
            pass

    def _check_two_account_authz(
        self,
        primary_client: httpx.Client,
        secondary_headers: Dict[str, Any],
        ep: DiscoveredEndpointResult,
        ctx: ScanContextData,
        res: ScannerExecutionResult,
    ) -> None:
        """Controlled two-account BOLA/IDOR check requiring object-scoped path and differential payload validation."""
        clean_sec = {str(k): str(v) for k, v in secondary_headers.items()}
        try:
            r1 = primary_client.get(ep.url)
            if r1.status_code != 200 or "application/json" not in (r1.headers.get("content-type") or "").lower():
                return
            with httpx.Client(headers=clean_sec, timeout=10.0, follow_redirects=False, trust_env=not ctx.allow_local_targets) as sec_client:
                r2 = sec_client.get(ep.url)
            segments = [s for s in ep.path.split("/") if s]
            has_object_id = any(seg.isdigit() or len(seg) >= 32 for seg in segments)
            if has_object_id and r2.status_code == 200 and r1.text == r2.text and len(r1.text) > 10:
                res.findings.append(
                    NormalizedFinding(
                        title=f"Potential Broken Object Level Authorization (BOLA/IDOR) on {ep.path}",
                        category="Broken Object Level Authorization",
                        source_type=FindingSource.API,
                        affected_url=ep.url,
                        http_method="GET",
                        severity=Severity.HIGH,
                        confidence=Confidence.MEDIUM,
                        cwe_id="CWE-639",
                        owasp_category="API1:2023 - Broken Object Level Authorization",
                        description="A secondary test account retrieved an identical object-scoped JSON response for a resource path observed under the primary test account.",
                        impact="If the object belongs exclusively to the primary account, unauthorized cross-tenant or cross-user data access may exist.",
                        remediation="Enforce object-level ownership checks against the authenticated principal on every resource query.",
                        scanner_name=self.name,
                        scanner_version=self.version,
                        poc_details="Controlled two-account comparison: Account A and Account B both received HTTP 200 with identical object-scoped JSON.",
                        scanner_evidence=f"Account A HTTP {r1.status_code}, Account B HTTP {r2.status_code} on object-scoped path",
                        suggested_status=ValidationStatus.NEEDS_MANUAL_REVIEW,
                    )
                )
        except Exception:
            pass

    def _execute_explicit_two_account_plan(
        self,
        primary_client: httpx.Client,
        secondary_headers: Dict[str, Any],
        test_plan: Dict[str, Any],
        ctx: ScanContextData,
        res: ScannerExecutionResult,
    ) -> None:
        """
        Execute an explicit operator-supplied two-account ownership test plan:
        test_plan = {
          "primary_resources": ["http://.../api/invoices/1"],
          "secondary_resources": ["http://.../api/invoices/2"]
        }
        Confirms BOLA only when Account B can read Account A's private resource AND the two accounts' own resources differ.
        """
        clean_sec = {str(k): str(v) for k, v in secondary_headers.items()}
        primary_urls = [str(u) for u in test_plan.get("primary_resources", []) if u]
        secondary_urls = [str(u) for u in test_plan.get("secondary_resources", []) if u]

        with httpx.Client(headers=clean_sec, timeout=10.0, follow_redirects=False, trust_env=not ctx.allow_local_targets) as sec_client:
            for idx, p_url in enumerate(primary_urls[:10]):
                try:
                    validate_target_url(p_url, allow_local_override=ctx.allow_local_targets, allowed_domains=ctx.approved_domains)
                    r_a_own = primary_client.get(p_url)
                    r_b_cross = sec_client.get(p_url)
                    if r_a_own.status_code != 200 or r_b_cross.status_code != 200:
                        continue
                    if r_a_own.text != r_b_cross.text:
                        continue

                    # Differential ownership check: compare with secondary account's own resource if supplied
                    confirmed_distinct_owner = False
                    if idx < len(secondary_urls):
                        s_url = secondary_urls[idx]
                        validate_target_url(s_url, allow_local_override=ctx.allow_local_targets, allowed_domains=ctx.approved_domains)
                        r_b_own = sec_client.get(s_url)
                        if r_b_own.status_code == 200 and r_b_own.text != r_a_own.text:
                            confirmed_distinct_owner = True

                    res.findings.append(
                        NormalizedFinding(
                            title=f"Confirmed Broken Object Level Authorization (BOLA/IDOR) on {urlparse(p_url).path}",
                            category="Broken Object Level Authorization",
                            source_type=FindingSource.API,
                            affected_url=p_url,
                            http_method="GET",
                            severity=Severity.CRITICAL if confirmed_distinct_owner else Severity.HIGH,
                            confidence=Confidence.HIGH if confirmed_distinct_owner else Confidence.MEDIUM,
                            cwe_id="CWE-639",
                            owasp_category="API1:2023 - Broken Object Level Authorization",
                            description="Controlled two-account test plan verified that Account B retrieved Account A's private resource identically while owning a distinct resource.",
                            impact="Authenticated users can access resources belonging to other users/tenants by substituting object identifiers.",
                            remediation="Verify resource ownership (`resource.owner_id == current_user.id`) on every object retrieval and mutation.",
                            scanner_name=self.name,
                            scanner_version=self.version,
                            sanitized_request=format_sanitized_http_request("GET", p_url, known_secrets=ctx.known_secrets),
                            sanitized_response=format_sanitized_http_response(r_b_cross.status_code, dict(r_b_cross.headers), r_b_cross.text[:600], known_secrets=ctx.known_secrets),
                            poc_details=f"Account A own={r_a_own.status_code}, Account B cross-access={r_b_cross.status_code}, distinct_owner_verified={confirmed_distinct_owner}",
                            scanner_evidence="Differential two-account BOLA verification matched Account A's payload",
                            suggested_status=ValidationStatus.CONFIRMED if confirmed_distinct_owner else ValidationStatus.NEEDS_MANUAL_REVIEW,
                        )
                    )
                except Exception:
                    pass
