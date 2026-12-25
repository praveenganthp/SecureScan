import ipaddress
import socket
from dataclasses import dataclass
from typing import Iterable, List, Optional
from urllib.parse import urljoin, urlparse

from app.core.config import get_settings

BLOCKED_METADATA_HOSTS = {
    "169.254.169.254",
    "metadata.google.internal",
    "metadata.goog",
    "100.100.100.200",
    "fd00:ec2::254",
}


class SSRFBlockedError(ValueError):
    """Raised when a URL or resolved IP violates SSRF / target safety policy."""


@dataclass
class TargetValidationResult:
    normalized_url: str
    scheme: str
    hostname: str
    port: int
    resolved_ips: List[str]
    is_local_target: bool


def _is_forbidden_ip(
    ip_str: str,
    allow_local: bool,
    hostname: str,
    local_allowlist: Iterable[str],
) -> bool:
    if ip_str in BLOCKED_METADATA_HOSTS or hostname.lower() in BLOCKED_METADATA_HOSTS:
        return True
    ip_obj = ipaddress.ip_address(ip_str)
    # Link-local metadata range is always blocked even in local lab mode
    if ip_obj.is_link_local or ip_obj.is_multicast or ip_obj.is_unspecified or ip_obj.is_reserved:
        return True
    if ip_obj.is_loopback or ip_obj.is_private:
        if allow_local and hostname.lower() in {h.lower() for h in local_allowlist}:
            return False
        return True
    return False


def validate_target_url(
    url: str,
    *,
    allow_local_override: Optional[bool] = None,
    local_allowlist_override: Optional[Iterable[str]] = None,
    allowed_domains: Optional[Iterable[str]] = None,
) -> TargetValidationResult:
    settings = get_settings()
    allow_local = (
        settings.ALLOW_LOCAL_SCAN_TARGETS
        if allow_local_override is None
        else allow_local_override
    )
    local_allowlist = (
        settings.local_allowlist_hosts
        if local_allowlist_override is None
        else list(local_allowlist_override)
    )

    if not url or not isinstance(url, str):
        raise SSRFBlockedError("Target URL is required.")

    parsed = urlparse(url.strip())
    if parsed.scheme not in ("http", "https"):
        raise SSRFBlockedError(f"Unsupported URL scheme '{parsed.scheme}'. Only http and https are allowed.")
    if not parsed.hostname:
        raise SSRFBlockedError("Target URL must include a valid hostname.")
    if parsed.username or parsed.password:
        raise SSRFBlockedError("Embedded credentials in URLs are not permitted.")

    hostname = parsed.hostname.lower().strip(".")
    if hostname in BLOCKED_METADATA_HOSTS:
        raise SSRFBlockedError(f"Destination '{hostname}' is a restricted metadata host.")

    if allowed_domains is not None:
        normalized_allowed = {d.lower().strip(".") for d in allowed_domains if d.strip()}
        if normalized_allowed and not any(
            hostname == d or hostname.endswith(f".{d}") for d in normalized_allowed
        ):
            raise SSRFBlockedError(f"Hostname '{hostname}' is outside approved target domains.")

    port = parsed.port or (443 if parsed.scheme == "https" else 80)

    try:
        addr_info = socket.getaddrinfo(hostname, port, type=socket.SOCK_STREAM)
    except socket.gaierror as exc:
        raise SSRFBlockedError(f"DNS resolution failed for '{hostname}': {exc}") from exc

    resolved_ips: List[str] = []
    is_local_target = False
    for info in addr_info:
        ip_str = info[4][0].split("%")[0]
        if ip_str not in resolved_ips:
            resolved_ips.append(ip_str)
        if _is_forbidden_ip(ip_str, allow_local, hostname, local_allowlist):
            raise SSRFBlockedError(
                f"Resolved IP '{ip_str}' for '{hostname}' is blocked by SSRF policy "
                "(private, loopback, link-local, or reserved destination)."
            )
        ip_obj = ipaddress.ip_address(ip_str)
        if ip_obj.is_loopback or ip_obj.is_private:
            is_local_target = True

    if not resolved_ips:
        raise SSRFBlockedError(f"No IP addresses resolved for '{hostname}'.")

    normalized_path = parsed.path or "/"
    netloc = hostname if parsed.port is None else f"{hostname}:{parsed.port}"
    normalized_url = f"{parsed.scheme}://{netloc}{normalized_path}"
    if parsed.query:
        normalized_url += f"?{parsed.query}"

    return TargetValidationResult(
        normalized_url=normalized_url,
        scheme=parsed.scheme,
        hostname=hostname,
        port=port,
        resolved_ips=resolved_ips,
        is_local_target=is_local_target,
    )


def validate_redirect_destination(
    current_url: str,
    location: str,
    *,
    allowed_domains: Iterable[str],
    allow_local_override: Optional[bool] = None,
) -> TargetValidationResult:
    resolved_url = urljoin(current_url, location)
    return validate_target_url(
        resolved_url,
        allow_local_override=allow_local_override,
        allowed_domains=allowed_domains,
    )


def revalidate_dns_consistency(
    url: str,
    expected_ips: Iterable[str],
    *,
    allow_local_override: Optional[bool] = None,
) -> TargetValidationResult:
    """Re-resolve DNS immediately before connecting to detect DNS rebinding."""
    result = validate_target_url(url, allow_local_override=allow_local_override)
    expected_set = set(expected_ips)
    if expected_set and not expected_set.intersection(result.resolved_ips):
        raise SSRFBlockedError(
            f"Potential DNS rebinding detected for '{result.hostname}': "
            f"initial IPs {sorted(expected_set)} vs current {result.resolved_ips}"
        )
    return result
