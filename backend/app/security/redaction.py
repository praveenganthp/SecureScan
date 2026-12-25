import re
from typing import Any, Dict, Iterable, List

REDACTED = "[REDACTED]"

SENSITIVE_HEADER_NAMES = {
    "authorization",
    "proxy-authorization",
    "cookie",
    "set-cookie",
    "x-api-key",
    "x-auth-token",
    "x-csrf-token",
    "x-xsrf-token",
    "x-zap-api-key",
}

SENSITIVE_KEY_SUBSTRINGS = (
    "password",
    "passwd",
    "pwd",
    "secret",
    "token",
    "api_key",
    "apikey",
    "authorization",
    "cookie",
    "session",
    "credential",
    "private_key",
)

_BEARER_RE = re.compile(r"(Bearer\s+)[A-Za-z0-9\-._~+/]+=*", re.IGNORECASE)
_BASIC_RE = re.compile(r"(Basic\s+)[A-Za-z0-9+/=]+", re.IGNORECASE)
_HEADER_LINE_RE = re.compile(
    r"(?im)^(authorization|proxy-authorization|cookie|set-cookie|x-api-key|x-auth-token|x-zap-api-key)\s*:\s*.*$"
)
_JSON_SECRET_RE = re.compile(
    r'(?i)("?(?:password|passwd|secret|token|access_token|refresh_token|api_key|apikey|session_id|cookie)"?\s*:\s*")([^"]*)(")'
)
_QUERY_SECRET_RE = re.compile(
    r"(?i)([?&](?:password|passwd|token|access_token|api_key|apikey|secret|session)=)([^&\s]+)"
)


def redact_text(text: str | None, known_secrets: Iterable[str] = ()) -> str:
    if not text:
        return ""
    result = text
    for secret in known_secrets:
        if secret and len(secret) >= 4:
            result = result.replace(secret, REDACTED)
    result = _BEARER_RE.sub(rf"\1{REDACTED}", result)
    result = _BASIC_RE.sub(rf"\1{REDACTED}", result)
    result = _HEADER_LINE_RE.sub(lambda m: f"{m.group(1)}: {REDACTED}", result)
    result = _JSON_SECRET_RE.sub(rf"\1{REDACTED}\3", result)
    result = _QUERY_SECRET_RE.sub(rf"\1{REDACTED}", result)
    return result


def redact_headers(headers: Dict[str, Any] | None, known_secrets: Iterable[str] = ()) -> Dict[str, str]:
    if not headers:
        return {}
    cleaned: Dict[str, str] = {}
    for k, v in headers.items():
        if k.lower() in SENSITIVE_HEADER_NAMES:
            cleaned[k] = REDACTED
        else:
            cleaned[k] = redact_text(str(v), known_secrets=known_secrets)
    return cleaned


def redact_dict(data: Any, known_secrets: Iterable[str] = ()) -> Any:
    if isinstance(data, dict):
        out: Dict[str, Any] = {}
        for k, v in data.items():
            kl = str(k).lower()
            if any(sub in kl for sub in SENSITIVE_KEY_SUBSTRINGS):
                out[k] = REDACTED
            else:
                out[k] = redact_dict(v, known_secrets=known_secrets)
        return out
    if isinstance(data, list):
        return [redact_dict(item, known_secrets=known_secrets) for item in data]
    if isinstance(data, str):
        return redact_text(data, known_secrets=known_secrets)
    return data


def format_sanitized_http_request(
    method: str,
    url: str,
    headers: Dict[str, Any] | None = None,
    body: str | None = None,
    known_secrets: Iterable[str] = (),
) -> str:
    lines: List[str] = [f"{method.upper()} {redact_text(url, known_secrets)}"]
    for k, v in redact_headers(headers, known_secrets).items():
        lines.append(f"{k}: {v}")
    if body:
        lines.append("")
        lines.append(redact_text(body[:4000], known_secrets))
    return "\n".join(lines)


def format_sanitized_http_response(
    status_code: int,
    headers: Dict[str, Any] | None = None,
    body: str | None = None,
    known_secrets: Iterable[str] = (),
) -> str:
    lines: List[str] = [f"HTTP {status_code}"]
    for k, v in redact_headers(headers, known_secrets).items():
        lines.append(f"{k}: {v}")
    if body:
        lines.append("")
        lines.append(redact_text(body[:4000], known_secrets))
    return "\n".join(lines)
