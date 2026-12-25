import re
import ssl
import socket
import time
from datetime import datetime, timezone
from typing import Dict, List, Set, Tuple
from urllib.parse import parse_qsl, urlencode, urljoin, urlparse, urlunparse

import httpx

from app.models.enums import Confidence, FindingSource, Severity, ValidationStatus
from app.scanners.interfaces.base import (
    NormalizedFinding,
    ScanContextData,
    ScannerAdapter,
    ScannerExecutionResult,
    ScannerLimitation,
)
from app.security.redaction import format_sanitized_http_request, format_sanitized_http_response
from app.security.scope import check_url_in_scope
from app.security.ssrf import SSRFBlockedError, validate_redirect_destination, validate_target_url


SENSITIVE_PATHS = [
    ("/.env", "ENV_EXPOSURE", "Exposed Environment Configuration File (.env)", Severity.CRITICAL, "CWE-200", ("DB_PASSWORD=", "SECRET_KEY=", "AWS_ACCESS_KEY", "API_KEY=", "DATABASE_URL=")),
    ("/.git/HEAD", "GIT_EXPOSURE", "Exposed Git Repository Metadata (.git/HEAD)", Severity.HIGH, "CWE-538", ("ref: refs/",)),
    ("/actuator/env", "ACTUATOR_EXPOSURE", "Exposed Spring Boot Actuator Environment Endpoint", Severity.HIGH, "CWE-200", ('"activeProfiles"', '"propertySources"')),
    ("/server-status", "SERVER_STATUS_EXPOSURE", "Exposed Web Server Status Page", Severity.MEDIUM, "CWE-200", ("Apache Server Status", "Total accesses:")),
]

REDIRECT_PARAM_NAMES = {"next", "redirect", "redirect_uri", "return", "return_to", "url", "goto", "dest"}


class CustomChecksScanner(ScannerAdapter):
    name = "SecureScan Custom HTTP/TLS Checks"
    version = "1.0.0"

    def _build_client(self, ctx: ScanContextData) -> httpx.Client:
        cookies = {c["name"]: c["value"] for c in ctx.session_cookies if "name" in c and "value" in c}
        headers = {"User-Agent": "SecureScan-Authorized-Scanner/1.0"}
        headers.update(ctx.session_headers)
        return httpx.Client(
            headers=headers,
            cookies=cookies,
            timeout=12.0,
            follow_redirects=False,
            verify=True,
            trust_env=not ctx.allow_local_targets,
        )

    def _safe_get(
        self,
        client: httpx.Client,
        url: str,
        ctx: ScanContextData,
        max_redirects: int = 3,
    ) -> Tuple[httpx.Response | None, str]:
        current_url = url
        for _ in range(max_redirects + 1):
            validate_target_url(
                current_url,
                allow_local_override=ctx.allow_local_targets,
                allowed_domains=ctx.approved_domains,
            )
            resp = client.get(current_url)
            if resp.is_redirect and resp.headers.get("location"):
                next_info = validate_redirect_destination(
                    current_url,
                    resp.headers["location"],
                    allowed_domains=ctx.approved_domains,
                    allow_local_override=ctx.allow_local_targets,
                )
                in_scope, _ = check_url_in_scope(
                    next_info.normalized_url,
                    approved_domains=ctx.approved_domains,
                    include_patterns=ctx.include_patterns,
                    exclude_patterns=ctx.exclude_patterns,
                )
                if not in_scope:
                    return resp, current_url
                current_url = next_info.normalized_url
                continue
            return resp, current_url
        return None, current_url

    def run(self, ctx: ScanContextData) -> ScannerExecutionResult:
        res = ScannerExecutionResult(scanner_name=self.name, scanner_version=self.version)
        urls_to_check: List[str] = [ctx.target_url]
        for page in ctx.discovered_pages:
            if page.crawl_status == "crawled":
                for candidate in (page.url, page.normalized_url):
                    if candidate and candidate not in urls_to_check:
                        urls_to_check.append(candidate)

        urls_to_check = urls_to_check[: min(len(urls_to_check), 40)]
        delay = 1.0 / max(ctx.rate_limit_rps, 0.5)
        reported_site_headers: Set[str] = set()
        reported_cookies: Set[str] = set()
        tls_checked_hosts: Set[str] = set()

        with self._build_client(ctx) as client:
            for url in urls_to_check:
                if ctx.is_cancelled():
                    break
                time.sleep(delay)
                try:
                    resp, final_url = self._safe_get(client, url, ctx)
                    if resp is None:
                        continue
                    res.pages_tested += 1
                    parsed = urlparse(final_url)
                    host_key = f"{parsed.scheme}://{parsed.netloc}"

                    # 1. TLS Inspection (once per HTTPS host)
                    if parsed.scheme == "https" and parsed.netloc not in tls_checked_hosts:
                        tls_checked_hosts.add(parsed.netloc)
                        self._check_tls(parsed.hostname or "", parsed.port or 443, final_url, res)

                    # 2. HTTP Security Headers (report missing headers once per origin/route)
                    self._check_security_headers(resp, final_url, host_key, reported_site_headers, ctx, res)

                    # 3. Cookie Security Attributes
                    self._check_cookies(resp, final_url, parsed.scheme == "https", reported_cookies, ctx, res)

                    # 4. Mixed Content on HTTPS pages
                    if parsed.scheme == "https" and "text/html" in (resp.headers.get("content-type") or "").lower():
                        self._check_mixed_content(resp, final_url, ctx, res)

                    # 5. Open Redirect check on redirect query params (check original url before redirect as well)
                    self._check_open_redirect(client, url, ctx, res)
                    if final_url != url:
                        self._check_open_redirect(client, final_url, ctx, res)

                    # 6. Active non-destructive reflected input check (only when active scanning is explicitly allowed)
                    if ctx.allow_active_scanning:
                        self._check_reflected_input(client, final_url, ctx, res)

                except SSRFBlockedError as exc:
                    ctx.log("WARNING", "scanning", f"Skipped {url} due to SSRF policy: {exc}")
                except Exception as exc:
                    res.limitations.append(
                        ScannerLimitation(
                            scanner=self.name,
                            reason=f"HTTP check failed on {url}: {exc}",
                            impact="Header and cookie checks could not be completed for this URL.",
                        )
                    )

            # 7. Sensitive path exposure check on base target root (non-destructive)
            if not ctx.is_cancelled():
                self._check_sensitive_paths(client, ctx, res)

        return res

    def _check_tls(self, hostname: str, port: int, url: str, res: ScannerExecutionResult) -> None:
        if not hostname:
            return
        try:
            ssl_ctx = ssl.create_default_context()
            with socket.create_connection((hostname, port), timeout=6) as sock:
                with ssl_ctx.wrap_socket(sock, server_hostname=hostname) as ssock:
                    proto = ssock.version()
                    cert = ssock.getpeercert()
                    if proto in ("TLSv1", "TLSv1.1", "SSLv3"):
                        res.findings.append(
                            NormalizedFinding(
                                title=f"Deprecated TLS Protocol Negotiated ({proto})",
                                category="Cryptographic Configuration",
                                source_type=FindingSource.CUSTOM,
                                affected_url=url,
                                severity=Severity.HIGH,
                                confidence=Confidence.HIGH,
                                cwe_id="CWE-326",
                                owasp_category="A02:2021 - Cryptographic Failures",
                                description=f"The server negotiated {proto}, which is deprecated and susceptible to known cryptographic weaknesses.",
                                impact="Traffic confidentiality and integrity may be weakened against downgrade or cryptographic attacks.",
                                remediation="Disable TLS 1.0/1.1 and configure the TLS terminator to allow only TLS 1.2 and TLS 1.3 with AEAD cipher suites.",
                                scanner_name=self.name,
                                scanner_version=self.version,
                                scanner_evidence=f"Negotiated protocol: {proto}",
                                references=["https://owasp.org/Top10/A02_2021-Cryptographic_Failures/"],
                                suggested_status=ValidationStatus.CONFIRMED,
                            )
                        )
                    if cert and "notAfter" in cert:
                        exp = datetime.strptime(cert["notAfter"], "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
                        days_left = (exp - datetime.now(timezone.utc)).days
                        if days_left < 14:
                            res.findings.append(
                                NormalizedFinding(
                                    title="TLS Certificate Near Expiration or Expired",
                                    category="Cryptographic Configuration",
                                    source_type=FindingSource.CUSTOM,
                                    affected_url=url,
                                    severity=Severity.MEDIUM if days_left >= 0 else Severity.HIGH,
                                    confidence=Confidence.HIGH,
                                    cwe_id="CWE-298",
                                    owasp_category="A02:2021 - Cryptographic Failures",
                                    description=f"The TLS certificate expires on {exp.isoformat()} ({days_left} days remaining).",
                                    impact="Expired certificates trigger browser security errors and disrupt trusted client connections.",
                                    remediation="Renew and deploy a valid TLS certificate prior to expiration.",
                                    scanner_name=self.name,
                                    scanner_version=self.version,
                                    scanner_evidence=f"Certificate notAfter={cert['notAfter']}",
                                    suggested_status=ValidationStatus.CONFIRMED,
                                )
                            )
        except ssl.SSLCertVerificationError as exc:
            res.findings.append(
                NormalizedFinding(
                    title="TLS Certificate Verification Failed",
                    category="Cryptographic Configuration",
                    source_type=FindingSource.CUSTOM,
                    affected_url=url,
                    severity=Severity.HIGH,
                    confidence=Confidence.HIGH,
                    cwe_id="CWE-295",
                    owasp_category="A02:2021 - Cryptographic Failures",
                    description=f"TLS certificate validation failed during handshake: {exc}",
                    impact="Clients cannot verify server identity, exposing connections to MitM interception.",
                    remediation="Install a trusted CA-signed certificate matching the target hostname.",
                    scanner_name=self.name,
                    scanner_version=self.version,
                    scanner_evidence=str(exc),
                    suggested_status=ValidationStatus.CONFIRMED,
                )
            )
        except Exception as exc:
            res.limitations.append(
                ScannerLimitation(
                    scanner=self.name,
                    reason=f"TLS handshake check could not complete for {hostname}:{port}: {exc}",
                    impact="TLS protocol and certificate validity could not be verified.",
                )
            )

    def _check_security_headers(
        self,
        resp: httpx.Response,
        url: str,
        host_key: str,
        reported: Set[str],
        ctx: ScanContextData,
        res: ScannerExecutionResult,
    ) -> None:
        headers_lower = {k.lower(): v for k, v in resp.headers.items()}
        req_str = format_sanitized_http_request("GET", url, dict(resp.request.headers), known_secrets=ctx.known_secrets)
        resp_str = format_sanitized_http_response(resp.status_code, dict(resp.headers), None, known_secrets=ctx.known_secrets)

        checks = [
            (
                "content-security-policy",
                "Missing Content-Security-Policy (CSP) Header",
                Severity.MEDIUM,
                "CWE-693",
                "Content-Security-Policy restricts where scripts, styles, and frames can load from, providing defense-in-depth against XSS.",
                "Define a strict Content-Security-Policy header avoiding 'unsafe-inline' and wildcard script sources.",
            ),
            (
                "x-content-type-options",
                "Missing X-Content-Type-Options Header",
                Severity.LOW,
                "CWE-16",
                "Without X-Content-Type-Options: nosniff, browsers may MIME-sniff responses into executable content types.",
                "Set `X-Content-Type-Options: nosniff` on all HTTP responses.",
            ),
            (
                "x-frame-options",
                "Missing Clickjacking Protection (X-Frame-Options / frame-ancestors)",
                Severity.LOW,
                "CWE-1021",
                "The response lacks X-Frame-Options and a CSP frame-ancestors directive, potentially allowing UI redressing (clickjacking).",
                "Set `Content-Security-Policy: frame-ancestors 'self'` (or `'none'`) and `X-Frame-Options: DENY` or `SAMEORIGIN`.",
            ),
            (
                "referrer-policy",
                "Missing Referrer-Policy Header",
                Severity.INFO,
                "CWE-200",
                "Without Referrer-Policy, sensitive URL query parameters may leak in Referer headers to third-party origins.",
                "Set `Referrer-Policy: strict-origin-when-cross-origin` or `no-referrer`.",
            ),
        ]

        if urlparse(url).scheme == "https":
            checks.append(
                (
                    "strict-transport-security",
                    "Missing Strict-Transport-Security (HSTS) Header",
                    Severity.MEDIUM,
                    "CWE-319",
                    "HTTPS responses without HSTS allow initial plaintext HTTP downgrade opportunities.",
                    "Set `Strict-Transport-Security: max-age=31536000; includeSubDomains` over HTTPS.",
                )
            )

        for hdr, title, sev, cwe, desc, rem in checks:
            if hdr == "x-frame-options" and "frame-ancestors" in headers_lower.get("content-security-policy", "").lower():
                continue
            if hdr not in headers_lower:
                dedup_key = f"{host_key}:{hdr}"
                if dedup_key in reported:
                    continue
                reported.add(dedup_key)
                res.findings.append(
                    NormalizedFinding(
                        title=title,
                        category="Security Misconfiguration",
                        source_type=FindingSource.CUSTOM,
                        affected_url=url,
                        http_method="GET",
                        severity=sev,
                        confidence=Confidence.HIGH,
                        cwe_id=cwe,
                        owasp_category="A05:2021 - Security Misconfiguration",
                        description=desc,
                        impact="Reduced browser-enforced defense-in-depth against client-side attacks.",
                        remediation=rem,
                        scanner_name=self.name,
                        scanner_version=self.version,
                        sanitized_request=req_str,
                        sanitized_response=resp_str,
                        scanner_evidence=f"Header '{hdr}' absent in HTTP {resp.status_code} response",
                        references=["https://owasp.org/www-project-secure-headers/"],
                        suggested_status=ValidationStatus.CONFIRMED,
                    )
                )

        # Server / X-Powered-By version disclosure
        for banner_hdr in ("x-powered-by", "server", "x-aspnet-version"):
            val = headers_lower.get(banner_hdr)
            if val and re.search(r"\d+\.\d+", val):
                dedup_key = f"{host_key}:banner:{banner_hdr}"
                if dedup_key in reported:
                    continue
                reported.add(dedup_key)
                res.findings.append(
                    NormalizedFinding(
                        title=f"Technology Stack Version Disclosed via {banner_hdr.title()} Header",
                        category="Information Disclosure",
                        source_type=FindingSource.CUSTOM,
                        affected_url=url,
                        http_method="GET",
                        severity=Severity.INFO,
                        confidence=Confidence.HIGH,
                        cwe_id="CWE-200",
                        owasp_category="A05:2021 - Security Misconfiguration",
                        description=f"The `{banner_hdr}` header exposes exact server/framework version details (`{val}`).",
                        impact="Helps attackers fingerprint exact software versions for targeted CVE lookup.",
                        remediation=f"Configure the server or reverse proxy to strip or generalize the `{banner_hdr}` header.",
                        scanner_name=self.name,
                        scanner_version=self.version,
                        sanitized_request=req_str,
                        sanitized_response=resp_str,
                        scanner_evidence=f"{banner_hdr}: {val}",
                        suggested_status=ValidationStatus.CONFIRMED,
                    )
                )

    def _check_cookies(
        self,
        resp: httpx.Response,
        url: str,
        is_https: bool,
        reported: Set[str],
        ctx: ScanContextData,
        res: ScannerExecutionResult,
    ) -> None:
        set_cookies = resp.headers.get_list("set-cookie")
        for raw_cookie in set_cookies:
            cookie_name = raw_cookie.split("=", 1)[0].strip()
            lower_attr = raw_cookie.lower()
            issues: List[str] = []
            if "httponly" not in lower_attr:
                issues.append("HttpOnly")
            if is_https and "secure" not in lower_attr:
                issues.append("Secure")
            if "samesite" not in lower_attr:
                issues.append("SameSite")
            if not issues:
                continue
            key = f"{urlparse(url).netloc}:{cookie_name}:{','.join(issues)}"
            if key in reported:
                continue
            reported.add(key)
            is_session_like = any(tok in cookie_name.lower() for tok in ("session", "sid", "auth", "token", "jwt"))
            sev = Severity.MEDIUM if is_session_like else Severity.LOW
            res.findings.append(
                NormalizedFinding(
                    title=f"Cookie '{cookie_name}' Missing Security Attributes ({', '.join(issues)})",
                    category="Session Management",
                    source_type=FindingSource.CUSTOM,
                    affected_url=url,
                    http_method="GET",
                    parameter=cookie_name,
                    severity=sev,
                    confidence=Confidence.HIGH,
                    cwe_id="CWE-614" if "Secure" in issues else "CWE-1004",
                    owasp_category="A05:2021 - Security Misconfiguration",
                    description=f"The Set-Cookie header for `{cookie_name}` omits: {', '.join(issues)}.",
                    impact="Missing HttpOnly exposes cookies to script access (XSS); missing Secure risks plaintext transmission; missing SameSite weakens CSRF protections.",
                    remediation="Set `HttpOnly`, `Secure` (over HTTPS), and `SameSite=Lax` or `Strict` on session and sensitive cookies.",
                    scanner_name=self.name,
                    scanner_version=self.version,
                    sanitized_response=f"Set-Cookie: {cookie_name}=[REDACTED]; attributes checked",
                    scanner_evidence=f"Missing attributes: {', '.join(issues)}",
                    suggested_status=ValidationStatus.CONFIRMED,
                )
            )

    def _check_mixed_content(
        self,
        resp: httpx.Response,
        url: str,
        ctx: ScanContextData,
        res: ScannerExecutionResult,
    ) -> None:
        matches = re.findall(r"""(?:src|href)=["'](http://[^"']+)["']""", resp.text[:100000], flags=re.IGNORECASE)
        if not matches:
            return
        res.findings.append(
            NormalizedFinding(
                title="Active/Passive Mixed Content Referenced Over HTTP on HTTPS Page",
                category="Transport Security",
                source_type=FindingSource.CUSTOM,
                affected_url=url,
                http_method="GET",
                severity=Severity.MEDIUM,
                confidence=Confidence.HIGH,
                cwe_id="CWE-311",
                owasp_category="A02:2021 - Cryptographic Failures",
                description=f"HTTPS page references {len(matches)} insecure `http://` resource URL(s).",
                impact="Insecure subresources can be intercepted or altered in transit.",
                remediation="Serve all subresources over HTTPS and enable `upgrade-insecure-requests` in CSP.",
                scanner_name=self.name,
                scanner_version=self.version,
                scanner_evidence=f"Example insecure reference: {matches[0]}",
                suggested_status=ValidationStatus.CONFIRMED,
            )
        )

    def _check_open_redirect(
        self,
        client: httpx.Client,
        url: str,
        ctx: ScanContextData,
        res: ScannerExecutionResult,
    ) -> None:
        parsed = urlparse(url)
        params = parse_qsl(parsed.query, keep_blank_values=True)
        for k, _ in params:
            if k.lower() not in REDIRECT_PARAM_NAMES:
                continue
            canary = "https://securescan-redirect-check.invalid/verify"
            new_q = [(pk, canary if pk == k else pv) for pk, pv in params]
            probe_url = urlunparse((parsed.scheme, parsed.netloc, parsed.path, "", urlencode(new_q), ""))
            try:
                validate_target_url(probe_url, allow_local_override=ctx.allow_local_targets, allowed_domains=ctx.approved_domains)
                resp = client.get(probe_url)
                loc = resp.headers.get("location", "")
                if resp.status_code in (301, 302, 303, 307, 308) and loc.startswith(canary):
                    res.findings.append(
                        NormalizedFinding(
                            title=f"Unvalidated Open Redirect via '{k}' Parameter",
                            category="Open Redirect",
                            source_type=FindingSource.CUSTOM,
                            affected_url=url,
                            http_method="GET",
                            parameter=k,
                            severity=Severity.MEDIUM,
                            confidence=Confidence.HIGH,
                            cwe_id="CWE-601",
                            owasp_category="A01:2021 - Broken Access Control",
                            description=f"Supplying an arbitrary external URL in query parameter `{k}` caused the server to issue an HTTP {resp.status_code} redirect to `{loc}`.",
                            impact="Attackers can craft phishing links on a trusted domain that redirect users to malicious destinations.",
                            remediation="Validate redirect targets against a strict allowlist of relative paths or approved hostnames.",
                            scanner_name=self.name,
                            scanner_version=self.version,
                            sanitized_request=format_sanitized_http_request("GET", probe_url, known_secrets=ctx.known_secrets),
                            sanitized_response=format_sanitized_http_response(resp.status_code, dict(resp.headers), None, known_secrets=ctx.known_secrets),
                            scanner_evidence=f"Location: {loc}",
                            suggested_status=ValidationStatus.CONFIRMED,
                        )
                    )
            except Exception:
                pass

    def _check_reflected_input(
        self,
        client: httpx.Client,
        url: str,
        ctx: ScanContextData,
        res: ScannerExecutionResult,
    ) -> None:
        parsed = urlparse(url)
        params = parse_qsl(parsed.query, keep_blank_values=True)
        if not params:
            return
        marker = 'securescan7x<probe>'
        for k, _ in params:
            new_q = [(pk, marker if pk == k else pv) for pk, pv in params]
            probe_url = urlunparse((parsed.scheme, parsed.netloc, parsed.path, "", urlencode(new_q), ""))
            try:
                validate_target_url(probe_url, allow_local_override=ctx.allow_local_targets, allowed_domains=ctx.approved_domains)
                resp = client.get(probe_url)
                ctype = (resp.headers.get("content-type") or "").lower()
                if "text/html" in ctype and marker in resp.text:
                    res.findings.append(
                        NormalizedFinding(
                            title=f"Unencoded HTML Reflection Detected in Parameter '{k}' (Potential XSS)",
                            category="Cross-Site Scripting (XSS)",
                            source_type=FindingSource.CUSTOM,
                            affected_url=url,
                            http_method="GET",
                            parameter=k,
                            severity=Severity.HIGH,
                            confidence=Confidence.MEDIUM,
                            cwe_id="CWE-79",
                            owasp_category="A03:2021 - Injection",
                            description=f"Benign probe characters `<` and `>` supplied in `{k}` were reflected unencoded in an HTML response.",
                            impact="If attacker-controlled script payloads are similarly unencoded in this context, arbitrary JavaScript execution in victim browsers may be possible.",
                            remediation="Apply context-aware HTML output encoding and enforce a restrictive Content-Security-Policy.",
                            scanner_name=self.name,
                            scanner_version=self.version,
                            sanitized_request=format_sanitized_http_request("GET", probe_url, known_secrets=ctx.known_secrets),
                            sanitized_response=format_sanitized_http_response(resp.status_code, dict(resp.headers), resp.text[:1200], known_secrets=ctx.known_secrets),
                            poc_details=f"Non-destructive angle-bracket marker reflected verbatim in parameter '{k}'.",
                            scanner_evidence=f"Unencoded marker '{marker}' observed in HTML body",
                            suggested_status=ValidationStatus.NEEDS_MANUAL_REVIEW,
                        )
                    )
            except Exception:
                pass

    def _check_sensitive_paths(
        self,
        client: httpx.Client,
        ctx: ScanContextData,
        res: ScannerExecutionResult,
    ) -> None:
        parsed = urlparse(ctx.target_url)
        origin = f"{parsed.scheme}://{parsed.netloc}"
        for path, _, title, sev, cwe, signatures in SENSITIVE_PATHS:
            probe_url = urljoin(origin, path)
            in_scope, _ = check_url_in_scope(
                probe_url,
                approved_domains=ctx.approved_domains,
                include_patterns=ctx.include_patterns,
                exclude_patterns=ctx.exclude_patterns,
            )
            if not in_scope:
                continue
            try:
                validate_target_url(probe_url, allow_local_override=ctx.allow_local_targets, allowed_domains=ctx.approved_domains)
                resp = client.get(probe_url)
                if resp.status_code == 200 and any(sig in resp.text for sig in signatures):
                    res.findings.append(
                        NormalizedFinding(
                            title=title,
                            category="Sensitive Data Exposure",
                            source_type=FindingSource.CUSTOM,
                            affected_url=probe_url,
                            http_method="GET",
                            severity=sev,
                            confidence=Confidence.HIGH,
                            cwe_id=cwe,
                            owasp_category="A05:2021 - Security Misconfiguration",
                            description=f"Sensitive resource `{path}` returned HTTP 200 with verifiable content signatures.",
                            impact="Exposed configuration or repository metadata can reveal internal paths, source code, or credentials.",
                            remediation=f"Block public access to `{path}` at the web server/reverse proxy and rotate any exposed secrets.",
                            scanner_name=self.name,
                            scanner_version=self.version,
                            sanitized_request=format_sanitized_http_request("GET", probe_url, known_secrets=ctx.known_secrets),
                            sanitized_response=format_sanitized_http_response(resp.status_code, dict(resp.headers), resp.text[:800], known_secrets=ctx.known_secrets),
                            scanner_evidence=f"Matched signature on {path}",
                            suggested_status=ValidationStatus.CONFIRMED,
                        )
                    )
            except Exception:
                pass
