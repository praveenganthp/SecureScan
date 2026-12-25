import fnmatch
import re
from typing import Iterable, List, Tuple
from urllib.parse import parse_qsl, urlencode, urlparse, urlunparse

DEFAULT_DESTRUCTIVE_EXCLUSIONS: List[str] = [
    "*/logout*",
    "*/log-out*",
    "*/signout*",
    "*/sign-out*",
    "*/auth/logout*",
    "*/account/delete*",
    "*/delete-account*",
    "*/users/delete*",
    "*/checkout*",
    "*/payment*",
    "*/billing/charge*",
    "*/admin/reset*",
    "*/admin/drop*",
]

TRACKING_QUERY_PARAMS = {"utm_source", "utm_medium", "utm_campaign", "utm_term", "utm_content", "fbclid", "gclid"}


def normalize_url(url: str) -> str:
    parsed = urlparse(url.strip())
    scheme = parsed.scheme.lower()
    netloc = parsed.netloc.lower()
    if (scheme == "http" and netloc.endswith(":80")) or (scheme == "https" and netloc.endswith(":443")):
        netloc = netloc.rsplit(":", 1)[0]
    path = re.sub(r"/+", "/", parsed.path or "/")
    if path != "/" and path.endswith("/"):
        path = path.rstrip("/")
    query_pairs = sorted(
        (k, v)
        for k, v in parse_qsl(parsed.query, keep_blank_values=True)
        if k.lower() not in TRACKING_QUERY_PARAMS
    )
    query = urlencode(query_pairs)
    return urlunparse((scheme, netloc, path, "", query, ""))


def url_signature_without_values(url: str) -> str:
    """Used for deduplicating parameterized routes like /items?id=1 vs /items?id=2."""
    parsed = urlparse(normalize_url(url))
    param_names = sorted({k for k, _ in parse_qsl(parsed.query, keep_blank_values=True)})
    query_sig = "&".join(param_names)
    return f"{parsed.scheme}://{parsed.netloc}{parsed.path}?{query_sig}" if query_sig else f"{parsed.scheme}://{parsed.netloc}{parsed.path}"


def is_in_domain_scope(url: str, approved_domains: Iterable[str]) -> bool:
    parsed = urlparse(url)
    host = (parsed.hostname or "").lower().strip(".")
    if not host:
        return False
    domains = [d.lower().strip(".") for d in approved_domains if d.strip()]
    return any(host == d or host.endswith(f".{d}") for d in domains)


def _matches_pattern(url: str, path: str, pattern: str) -> bool:
    p = pattern.strip()
    if not p:
        return False
    if p.startswith("regex:"):
        try:
            rx = re.compile(p[6:], re.IGNORECASE)
            return bool(rx.search(url) or rx.search(path))
        except re.error:
            return False
    return fnmatch.fnmatch(url, p) or fnmatch.fnmatch(path, p)


def check_url_in_scope(
    url: str,
    *,
    approved_domains: Iterable[str],
    include_patterns: Iterable[str] = (),
    exclude_patterns: Iterable[str] = (),
) -> Tuple[bool, str]:
    parsed = urlparse(url)
    if parsed.scheme not in ("http", "https"):
        return False, f"Unsupported scheme: {parsed.scheme}"

    if not is_in_domain_scope(url, approved_domains):
        return False, f"Host '{parsed.hostname}' is outside approved domains"

    path = parsed.path or "/"
    for pat in exclude_patterns:
        if _matches_pattern(url, path, pat):
            return False, f"Matched exclusion pattern '{pat}'"

    includes = [p.strip() for p in include_patterns if p.strip()]
    if includes:
        if not any(_matches_pattern(url, path, pat) for pat in includes):
            return False, "Did not match any inclusion pattern"

    return True, "In scope"
