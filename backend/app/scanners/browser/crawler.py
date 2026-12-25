import asyncio
import json
import time
from collections import deque
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple
from urllib.parse import parse_qsl, urljoin, urlparse

from playwright.async_api import Browser, BrowserContext, Page, async_playwright

from app.scanners.interfaces.base import (
    DiscoveredEndpointResult,
    DiscoveredPageResult,
    ScanContextData,
    ScannerLimitation,
)
from app.security.redaction import redact_text
from app.security.scope import check_url_in_scope, is_in_domain_scope, normalize_url, url_signature_without_values
from app.security.ssrf import SSRFBlockedError, validate_target_url


@dataclass
class CrawlResult:
    pages: List[DiscoveredPageResult] = field(default_factory=list)
    endpoints: List[DiscoveredEndpointResult] = field(default_factory=list)
    auth_verified: Optional[bool] = None
    auth_details: str = ""
    auth_landing_url: Optional[str] = None
    cookies: List[Dict[str, Any]] = field(default_factory=list)
    extra_headers: Dict[str, str] = field(default_factory=dict)
    forms_discovered: int = 0
    inputs_discovered: int = 0
    pages_discovered: int = 0
    pages_queued: int = 0
    pages_visited: int = 0
    pages_crawled: int = 0
    pages_failed: int = 0
    pages_skipped: int = 0
    spa_routes_discovered: int = 0
    websockets_discovered: int = 0
    graphql_operations_discovered: int = 0
    session_refreshes: int = 0
    limitations: List[ScannerLimitation] = field(default_factory=list)
    browser_version: str = ""


def _resolve_chrome_executable() -> Optional[str]:
    for candidate in (
        "/usr/bin/google-chrome",
        "/usr/bin/chromium",
        "/usr/bin/chromium-browser",
    ):
        if Path(candidate).exists():
            return candidate
    return None


def _parse_cookie_header(cookie_header: str, target_url: str) -> List[Dict[str, Any]]:
    parsed = urlparse(target_url)
    domain = parsed.hostname or ""
    cookies: List[Dict[str, Any]] = []
    for part in cookie_header.split(";"):
        part = part.strip()
        if "=" not in part:
            continue
        name, value = part.split("=", 1)
        cookies.append({"name": name.strip(), "value": value.strip(), "domain": domain, "path": "/"})
    return cookies


SPA_ROUTE_HOOK_SCRIPT = """
(() => {
  window.__securescanSpaRoutes = [];
  const recordRoute = (u) => {
    try {
      if (u && typeof u === 'string') {
        window.__securescanSpaRoutes.push(new URL(u, window.location.origin).href);
      }
    } catch {}
  };
  const origPush = history.pushState;
  const origReplace = history.replaceState;
  history.pushState = function(state, title, url) {
    recordRoute(url);
    return origPush.apply(this, arguments);
  };
  history.replaceState = function(state, title, url) {
    recordRoute(url);
    return origReplace.apply(this, arguments);
  };
  window.addEventListener('hashchange', () => recordRoute(window.location.href));
})();
"""


class PlaywrightCrawler:
    def run(self, ctx: ScanContextData, *, on_progress: Optional[Any] = None) -> CrawlResult:
        return asyncio.run(self._run_async(ctx, on_progress=on_progress))

    async def _run_async(self, ctx: ScanContextData, *, on_progress: Optional[Any] = None) -> CrawlResult:
        result = CrawlResult()
        start_time = time.monotonic()

        async with async_playwright() as p:
            exec_path = _resolve_chrome_executable()
            launch_kwargs: Dict[str, Any] = {
                "headless": True,
                "args": ["--proxy-bypass-list=127.0.0.1,localhost"] if ctx.allow_local_targets else [],
            }
            if exec_path:
                launch_kwargs["executable_path"] = exec_path
            try:
                browser: Browser = await p.chromium.launch(**launch_kwargs)
            except Exception:
                browser = await p.chromium.launch(headless=True)

            result.browser_version = f"Playwright/{browser.version}"
            ctx.log("INFO", "crawling", f"Initialized isolated browser context ({result.browser_version})")

            context_kwargs: Dict[str, Any] = {
                "ignore_https_errors": False,
                "user_agent": "SecureScan-Authorized-Scanner/1.0",
            }
            extra_headers: Dict[str, str] = {}

            if ctx.auth_method == "bearer" and ctx.auth_secrets.get("bearer_token"):
                extra_headers["Authorization"] = f"Bearer {ctx.auth_secrets['bearer_token']}"
            elif ctx.auth_method in ("headers", "api") and isinstance(ctx.auth_secrets.get("custom_headers"), dict):
                for k, v in ctx.auth_secrets["custom_headers"].items():
                    extra_headers[str(k)] = str(v)
            elif ctx.auth_method == "assisted" and isinstance(ctx.auth_secrets.get("assisted_storage_state"), dict):
                context_kwargs["storage_state"] = ctx.auth_secrets["assisted_storage_state"]

            if extra_headers:
                context_kwargs["extra_http_headers"] = extra_headers
                result.extra_headers = dict(extra_headers)

            context: BrowserContext = await browser.new_context(**context_kwargs)
            await context.add_init_script(SPA_ROUTE_HOOK_SCRIPT)

            if ctx.auth_method == "cookie" and ctx.auth_secrets.get("cookie_header"):
                parsed_cookies = _parse_cookie_header(ctx.auth_secrets["cookie_header"], ctx.target_url)
                if parsed_cookies:
                    await context.add_cookies(parsed_cookies)

            await self._handle_authentication(ctx, context, result)

            if ctx.is_cancelled():
                await context.close()
                await browser.close()
                return result

            await self._crawl_pages(ctx, context, result, start_time, on_progress=on_progress)

            try:
                result.cookies = await context.cookies()
            except Exception:
                result.cookies = []

            await context.close()
            await browser.close()

        return result

    async def _handle_authentication(
        self,
        ctx: ScanContextData,
        context: BrowserContext,
        result: CrawlResult,
    ) -> None:
        method = ctx.auth_method
        if method == "none":
            result.auth_verified = None
            result.auth_details = "Unauthenticated scan mode"
            return

        if method in ("cookie", "bearer", "headers", "api", "assisted"):
            # If API auth refresh payload is configured (e.g. login_url + username/password JSON), acquire token
            if method == "api" and ctx.auth_config.get("login_url") and ctx.auth_secrets.get("api_auth_payload"):
                await self._refresh_api_jwt(ctx, context, result)
                return

            page = await context.new_page()
            try:
                resp = await page.goto(ctx.target_url, wait_until="domcontentloaded", timeout=15000)
                body_text = (await page.content())[:8000]
                logged_out_ind = (ctx.auth_config.get("logged_out_indicator") or "").strip()
                success_ind = (ctx.auth_config.get("success_indicator") or "").strip()

                if logged_out_ind and logged_out_ind.lower() in body_text.lower():
                    result.auth_verified = False
                    result.auth_details = "Logged-out indicator detected with provided session credentials"
                elif success_ind:
                    result.auth_verified = success_ind.lower() in body_text.lower()
                    result.auth_details = (
                        "Success indicator verified" if result.auth_verified else "Success indicator not observed"
                    )
                elif resp and resp.status in (401, 403):
                    result.auth_verified = False
                    result.auth_details = f"Target returned HTTP {resp.status} during session check"
                else:
                    result.auth_verified = True
                    result.auth_details = f"Session credentials applied ({method})"
                ctx.log("INFO", "authenticating", result.auth_details)
            except Exception as exc:
                result.auth_verified = False
                result.auth_details = f"Authentication verification failed: {redact_text(str(exc), ctx.known_secrets)}"
                ctx.log("WARNING", "authenticating", result.auth_details)
            finally:
                await page.close()
            return

        if method == "form":
            login_url = ctx.auth_config.get("login_url") or ctx.target_url
            try:
                validate_target_url(
                    login_url,
                    allow_local_override=ctx.allow_local_targets,
                    allowed_domains=ctx.approved_domains,
                )
            except SSRFBlockedError as exc:
                result.auth_verified = False
                result.auth_details = f"Login URL blocked by SSRF/scope policy: {exc}"
                ctx.log("ERROR", "authenticating", result.auth_details)
                return

            username = ctx.auth_secrets.get("username", "")
            password = ctx.auth_secrets.get("password", "")
            user_sel = ctx.auth_config.get("username_selector") or (
                'input[type="email"], input[name*="user"], input[name*="email"], input[name="username"], input[type="text"]'
            )
            pass_sel = ctx.auth_config.get("password_selector") or 'input[type="password"]'
            submit_sel = ctx.auth_config.get("submit_selector") or (
                'button[type="submit"], input[type="submit"], button:has-text("Sign in"), button:has-text("Log in")'
            )
            success_ind = (ctx.auth_config.get("success_indicator") or "").strip()
            logged_out_ind = (ctx.auth_config.get("logged_out_indicator") or "").strip()
            post_login_url = (ctx.auth_config.get("post_login_url") or "").strip()

            page = await context.new_page()
            try:
                await page.goto(login_url, wait_until="domcontentloaded", timeout=20000)
                await page.locator(user_sel).first.fill(username, timeout=8000)
                await page.locator(pass_sel).first.fill(password, timeout=8000)
                try:
                    await page.locator(submit_sel).first.click(timeout=5000)
                except Exception:
                    await page.locator(pass_sel).first.press("Enter")

                try:
                    await page.wait_for_load_state("networkidle", timeout=10000)
                except Exception:
                    await page.wait_for_timeout(1200)

                current_url = page.url
                body_text = (await page.content())[:12000]
                if normalize_url(current_url) != normalize_url(login_url):
                    result.auth_landing_url = normalize_url(current_url)

                if logged_out_ind and logged_out_ind.lower() in body_text.lower():
                    result.auth_verified = False
                    result.auth_details = "Form login completed but logged-out indicator is still present"
                elif success_ind:
                    result.auth_verified = success_ind.lower() in body_text.lower()
                    result.auth_details = (
                        "Form login verified via success indicator"
                        if result.auth_verified
                        else "Success indicator not found after login submission"
                    )
                elif post_login_url and normalize_url(post_login_url) == normalize_url(current_url):
                    result.auth_verified = True
                    result.auth_details = "Form login verified via post-login URL redirect"
                elif normalize_url(current_url) != normalize_url(login_url):
                    result.auth_verified = True
                    result.auth_details = f"Form login navigated from login page to {current_url}"
                else:
                    result.auth_verified = False
                    result.auth_details = "Could not confirm login state change after form submission"

                ctx.log(
                    "INFO" if result.auth_verified else "WARNING",
                    "authenticating",
                    redact_text(result.auth_details, ctx.known_secrets),
                )
            except Exception as exc:
                result.auth_verified = False
                result.auth_details = f"Form authentication error: {redact_text(str(exc), ctx.known_secrets)}"
                ctx.log("ERROR", "authenticating", result.auth_details)
            finally:
                await page.close()

    async def _refresh_api_jwt(
        self,
        ctx: ScanContextData,
        context: BrowserContext,
        result: CrawlResult,
    ) -> None:
        import httpx

        login_url = ctx.auth_config.get("login_url") or ""
        payload = ctx.auth_secrets.get("api_auth_payload") or {}
        try:
            validate_target_url(
                login_url,
                allow_local_override=ctx.allow_local_targets,
                allowed_domains=ctx.approved_domains,
            )
            with httpx.Client(timeout=10.0, trust_env=not ctx.allow_local_targets) as hc:
                r = hc.post(login_url, json=payload)
                if r.status_code in (200, 201):
                    data = r.json()
                    tok = data.get("access_token") or data.get("token") or data.get("jwt")
                    if tok:
                        ctx.known_secrets.append(str(tok))
                        result.extra_headers["Authorization"] = f"Bearer {tok}"
                        await context.set_extra_http_headers(result.extra_headers)
                        result.auth_verified = True
                        result.auth_details = "JWT acquired via API login endpoint"
                        result.session_refreshes += 1
                        ctx.log("INFO", "authenticating", result.auth_details)
                        return
        except Exception as exc:
            ctx.log("WARNING", "authenticating", f"API JWT acquisition failed: {redact_text(str(exc), ctx.known_secrets)}")
        result.auth_verified = False

    async def _crawl_pages(
        self,
        ctx: ScanContextData,
        context: BrowserContext,
        result: CrawlResult,
        start_time: float,
        *,
        on_progress: Optional[Any] = None,
    ) -> None:
        seen_signatures: Set[str] = set()
        seen_endpoints: Set[Tuple[str, str]] = set()
        queue: deque[Tuple[str, int]] = deque()

        def _enqueue(url_str: str, depth: int) -> None:
            sig = url_signature_without_values(url_str)
            if sig in seen_signatures:
                return
            in_sc, reason = check_url_in_scope(
                url_str,
                approved_domains=ctx.approved_domains,
                include_patterns=ctx.include_patterns,
                exclude_patterns=ctx.exclude_patterns,
            )
            if in_sc:
                seen_signatures.add(sig)
                result.pages_discovered += 1
                result.pages_queued += 1
                queue.append((url_str, depth))
            elif is_in_domain_scope(url_str, ctx.approved_domains):
                seen_signatures.add(sig)
                result.pages_skipped += 1
                result.pages.append(
                    DiscoveredPageResult(
                        url=url_str,
                        normalized_url=url_str,
                        depth=depth,
                        authenticated=bool(result.auth_verified),
                        crawl_status="skipped",
                        error_reason=reason,
                    )
                )

        _enqueue(normalize_url(ctx.target_url), 0)
        for extra_seed in (result.auth_landing_url, ctx.auth_config.get("post_login_url")):
            if extra_seed:
                _enqueue(normalize_url(extra_seed), 0)

        page: Page = await context.new_page()

        def _on_websocket(ws: Any) -> None:
            try:
                ws_url = ws.url
                ep_key = ("WS", ws_url)
                if ep_key not in seen_endpoints:
                    seen_endpoints.add(ep_key)
                    result.websockets_discovered += 1
                    parsed_ws = urlparse(ws_url)
                    result.endpoints.append(
                        DiscoveredEndpointResult(
                            url=ws_url,
                            path=parsed_ws.path or "/",
                            http_method="WS",
                            source="playwright_websocket",
                            auth_required=bool(result.auth_verified),
                        )
                    )
            except Exception:
                pass

        def _on_response(resp: Any) -> None:
            try:
                req = resp.request
                rtype = req.resource_type
                rurl = req.url
                parsed_r = urlparse(rurl)
                if rtype in ("xhr", "fetch") or "/api/" in parsed_r.path.lower() or "graphql" in parsed_r.path.lower():
                    in_scope, _ = check_url_in_scope(
                        rurl,
                        approved_domains=ctx.approved_domains,
                        include_patterns=ctx.include_patterns,
                        exclude_patterns=ctx.exclude_patterns,
                    )
                    if not in_scope:
                        return

                    # Detect GraphQL queries/mutations
                    source_name = "playwright_xhr"
                    params = [
                        {"name": k, "in": "query"}
                        for k, _ in parse_qsl(parsed_r.query, keep_blank_values=True)
                    ]
                    if req.method.upper() == "POST" and req.post_data:
                        try:
                            body_json = json.loads(req.post_data)
                            if isinstance(body_json, dict) and ("query" in body_json or "operationName" in body_json):
                                source_name = "playwright_graphql"
                                result.graphql_operations_discovered += 1
                                op = body_json.get("operationName") or "anonymous_operation"
                                params.append({"name": "operationName", "in": "graphql", "value": str(op)})
                        except Exception:
                            pass

                    key = (req.method.upper(), f"{parsed_r.scheme}://{parsed_r.netloc}{parsed_r.path}")
                    if key not in seen_endpoints:
                        seen_endpoints.add(key)
                        result.endpoints.append(
                            DiscoveredEndpointResult(
                                url=normalize_url(rurl),
                                path=parsed_r.path or "/",
                                http_method=req.method.upper(),
                                source=source_name,
                                parameters=params,
                                request_content_type=req.headers.get("content-type"),
                                response_content_type=resp.headers.get("content-type"),
                                status_code=resp.status,
                                auth_required=bool(result.auth_verified),
                            )
                        )
            except Exception:
                pass

        page.on("websocket", _on_websocket)
        page.on("response", _on_response)
        delay_seconds = 1.0 / max(ctx.rate_limit_rps, 0.5)
        logged_out_ind = (ctx.auth_config.get("logged_out_indicator") or "").strip().lower()
        refreshed_once = False

        while queue and result.pages_crawled < ctx.max_pages:
            if ctx.is_cancelled():
                ctx.log("WARNING", "crawling", "Crawl aborted due to cancellation request")
                break
            if time.monotonic() - start_time > ctx.duration_limit_seconds:
                result.limitations.append(
                    ScannerLimitation(
                        scanner="PlaywrightCrawler",
                        reason="Scan duration limit reached during crawl",
                        impact=f"Remaining {len(queue)} queued URLs were not crawled.",
                    )
                )
                break

            url, depth = queue.popleft()
            if depth > ctx.max_crawl_depth:
                result.pages_skipped += 1
                result.pages.append(
                    DiscoveredPageResult(
                        url=url,
                        normalized_url=url,
                        depth=depth,
                        authenticated=bool(result.auth_verified),
                        crawl_status="skipped",
                        error_reason="Exceeded maximum crawl depth",
                    )
                )
                continue

            try:
                validate_target_url(
                    url,
                    allow_local_override=ctx.allow_local_targets,
                    allowed_domains=ctx.approved_domains,
                )
            except SSRFBlockedError as exc:
                result.pages_skipped += 1
                result.pages.append(
                    DiscoveredPageResult(
                        url=url,
                        normalized_url=url,
                        depth=depth,
                        authenticated=bool(result.auth_verified),
                        crawl_status="skipped",
                        error_reason=f"Blocked by SSRF policy: {exc}",
                    )
                )
                continue

            await asyncio.sleep(delay_seconds)
            result.pages_visited += 1
            try:
                resp = await page.goto(url, wait_until="domcontentloaded", timeout=15000)
                try:
                    await page.wait_for_load_state("networkidle", timeout=2500)
                except Exception:
                    pass

                # Scroll slightly to trigger lazy-loaded SPA components/routes
                try:
                    await page.evaluate("window.scrollTo(0, document.body.scrollHeight * 0.5)")
                    await page.wait_for_timeout(200)
                except Exception:
                    pass

                # Session expiration detection + one automatic re-auth/refresh if configured
                if result.auth_verified and not refreshed_once and ctx.auth_method in ("form", "api"):
                    body_snippet = (await page.content())[:4000].lower()
                    expired = (resp and resp.status == 401) or (
                        logged_out_ind and logged_out_ind in body_snippet and normalize_url(page.url) != normalize_url(ctx.auth_config.get("login_url") or "")
                    )
                    if expired:
                        refreshed_once = True
                        result.session_refreshes += 1
                        ctx.log("WARNING", "crawling", f"Detected session expiration at {url}; attempting re-authentication")
                        await self._handle_authentication(ctx, context, result)
                        resp = await page.goto(url, wait_until="domcontentloaded", timeout=15000)

                final_url = normalize_url(page.url)
                redirect_in_scope, redirect_reason = check_url_in_scope(
                    final_url,
                    approved_domains=ctx.approved_domains,
                    include_patterns=ctx.include_patterns,
                    exclude_patterns=ctx.exclude_patterns,
                )
                if not redirect_in_scope:
                    result.pages_skipped += 1
                    result.pages.append(
                        DiscoveredPageResult(
                            url=url,
                            normalized_url=url,
                            status_code=resp.status if resp else None,
                            depth=depth,
                            authenticated=bool(result.auth_verified),
                            crawl_status="skipped",
                            redirect_to=final_url,
                            error_reason=f"Redirect destination out of scope: {redirect_reason}",
                        )
                    )
                    continue

                status_code = resp.status if resp else None
                content_type = resp.headers.get("content-type") if resp else None
                title = (await page.title())[:450]

                extracted = await page.evaluate(
                    """() => {
                        const links = Array.from(document.querySelectorAll('a[href], [data-href], [data-route]')).map(
                            el => el.getAttribute('href') || el.getAttribute('data-href') || el.getAttribute('data-route')
                        );
                        const scripts = Array.from(document.querySelectorAll('script[src]')).map(s => s.getAttribute('src'));
                        const spaRoutes = Array.isArray(window.__securescanSpaRoutes) ? [...window.__securescanSpaRoutes] : [];
                        window.__securescanSpaRoutes = [];
                        let nextRoutes = [];
                        try {
                          const nd = document.getElementById('__NEXT_DATA__');
                          if (nd && nd.textContent) {
                            const parsed = JSON.parse(nd.textContent);
                            if (parsed.page) nextRoutes.push(parsed.page);
                          }
                        } catch {}
                        const forms = Array.from(document.querySelectorAll('form')).map(f => {
                            const inputs = Array.from(f.querySelectorAll('input, textarea, select')).map(el => ({
                                name: el.getAttribute('name') || el.getAttribute('id') || '',
                                type: el.getAttribute('type') || el.tagName.toLowerCase(),
                            }));
                            return {
                                action: f.getAttribute('action') || '',
                                method: (f.getAttribute('method') || 'GET').toUpperCase(),
                                inputs,
                            };
                        });
                        return { links, scripts, forms, spaRoutes, nextRoutes };
                    }"""
                )

                forms = extracted.get("forms", [])
                inputs_count = sum(len(f.get("inputs", [])) for f in forms)
                result.forms_discovered += len(forms)
                result.inputs_discovered += inputs_count
                result.pages_crawled += 1

                page_entry = DiscoveredPageResult(
                    url=url,
                    normalized_url=final_url,
                    status_code=status_code,
                    content_type=content_type,
                    title=title,
                    depth=depth,
                    authenticated=bool(result.auth_verified),
                    crawl_status="crawled",
                    forms_count=len(forms),
                    inputs_count=inputs_count,
                    redirect_to=final_url if final_url != url else None,
                    forms_metadata=forms,
                    script_urls=[urljoin(final_url, s) for s in extracted.get("scripts", []) if s],
                )
                result.pages.append(page_entry)

                for form in forms:
                    action_url = urljoin(final_url, form.get("action") or "")
                    parsed_a = urlparse(action_url)
                    if parsed_a.scheme in ("http", "https"):
                        f_in_scope, _ = check_url_in_scope(
                            action_url,
                            approved_domains=ctx.approved_domains,
                            include_patterns=ctx.include_patterns,
                            exclude_patterns=ctx.exclude_patterns,
                        )
                        if f_in_scope:
                            f_method = form.get("method", "GET").upper()
                            ep_key = (f_method, f"{parsed_a.scheme}://{parsed_a.netloc}{parsed_a.path}")
                            if ep_key not in seen_endpoints:
                                seen_endpoints.add(ep_key)
                                result.endpoints.append(
                                    DiscoveredEndpointResult(
                                        url=normalize_url(action_url),
                                        path=parsed_a.path or "/",
                                        http_method=f_method,
                                        source="html_form",
                                        parameters=[
                                            {"name": inp.get("name"), "type": inp.get("type"), "in": "form"}
                                            for inp in form.get("inputs", [])
                                            if inp.get("name")
                                        ],
                                        auth_required=bool(result.auth_verified),
                                    )
                                )

                candidate_links = list(extracted.get("links", [])) + list(extracted.get("spaRoutes", [])) + list(extracted.get("nextRoutes", []))
                for spa_r in extracted.get("spaRoutes", []):
                    if spa_r:
                        result.spa_routes_discovered += 1

                for href in candidate_links:
                    if not href or href.startswith(("#", "javascript:", "mailto:", "tel:")):
                        continue
                    abs_url = urljoin(final_url, href)
                    _enqueue(normalize_url(abs_url), depth + 1)

                if on_progress:
                    on_progress(url, result)
            except Exception as exc:
                result.pages_failed += 1
                result.pages.append(
                    DiscoveredPageResult(
                        url=url,
                        normalized_url=url,
                        depth=depth,
                        authenticated=bool(result.auth_verified),
                        crawl_status="failed",
                        error_reason=redact_text(str(exc), ctx.known_secrets),
                    )
                )

        if queue:
            result.limitations.append(
                ScannerLimitation(
                    scanner="PlaywrightCrawler",
                    reason=f"Reached configured max_pages ({ctx.max_pages})",
                    impact=f"{len(queue)} additional discovered URLs were not crawled.",
                )
            )
        await page.close()
