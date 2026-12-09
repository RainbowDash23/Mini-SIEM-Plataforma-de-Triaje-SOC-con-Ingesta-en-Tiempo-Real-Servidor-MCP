"""Linear-time parser for Nginx / Apache Combined Log Format access logs."""

from __future__ import annotations

import logging
import re
from datetime import datetime

from sentinelops_collector.models import (
    MAX_HTTP_PATH_CHARS,
    MAX_LINE_BYTES,
    MAX_RAW_PAYLOAD_CHARS,
    MAX_USER_AGENT_CHARS,
    MAX_USERNAME_CHARS,
    MetadataScalar,
    NormalizedEvent,
    Severity,
    format_utc_iso,
    is_line_within_limit,
    normalize_http_status,
    normalize_ip,
    sanitize_metadata,
    sanitize_text,
)

logger = logging.getLogger(__name__)

# Matches indicators used by apps/api/rules/http_sqli_xss_probe.yaml (T1190)
_EXPLOIT_NEEDLES: tuple[str, ...] = (
    "union select",
    "' or 1=1",
    "' or '1'='1",
    "sleep(",
    "<script",
    "onerror=",
    "javascript:",
    "onload=",
)

# Strictly linear-time anchored regex (disjoint character classes with explicit upper bounds)
_COMBINED_LOG_RE = re.compile(
    r"^(?P<ip>[0-9a-fA-F.:]{3,64}) "
    r"(?P<ident>[^\s]{1,64}) "
    r"(?P<user>[^\s]{1,128}) "
    r"\[(?P<time>[^\]\r\n]{1,64})\] "
    r'"(?P<request>[^"\r\n]{0,4096})" '
    r"(?P<status>\d{3}) "
    r"(?P<bytes>\d{1,16}|-)"
    r'(?: "(?P<referer>[^"\r\n]{0,2048})" "(?P<ua>[^"\r\n]{0,1024})")?$'
)


def _parse_clf_timestamp(raw_time: str) -> str | None:
    try:
        dt = datetime.strptime(raw_time, "%d/%b/%Y:%H:%M:%S %z")
    except ValueError:
        return None
    return format_utc_iso(dt)


def _split_request_line(request_line: str) -> tuple[str | None, str | None, str | None]:
    stripped = request_line.strip()
    if not stripped:
        return None, None, None
    parts = stripped.split(" ")
    method = sanitize_text(parts[0], max_length=16).strip().upper() or None
    if len(parts) == 1:
        return method, None, None
    if parts[-1].upper().startswith("HTTP/") and len(parts) >= 3:
        http_proto = sanitize_text(parts[-1], max_length=32).strip()
        path = sanitize_text(" ".join(parts[1:-1]), max_length=MAX_HTTP_PATH_CHARS)
        return method, path or None, http_proto or None
    path = sanitize_text(" ".join(parts[1:]), max_length=MAX_HTTP_PATH_CHARS)
    return method, path or None, None


def _contains_exploit_probe(text: str) -> bool:
    lower = text.lower()
    return any(needle in lower for needle in _EXPLOIT_NEEDLES)


def parse_nginx_line(line: str) -> NormalizedEvent | None:
    """Parse a single Nginx/Apache Combined Log Format line into a NormalizedEvent."""
    if not line or not line.strip():
        return None
    if not is_line_within_limit(line, MAX_LINE_BYTES):
        logger.warning("Skipping oversized nginx access line (> %d bytes)", MAX_LINE_BYTES)
        return None

    sanitized_line = sanitize_text(line, max_length=MAX_RAW_PAYLOAD_CHARS).strip()
    if not sanitized_line:
        return None

    match = _COMBINED_LOG_RE.match(sanitized_line)
    if not match:
        return None

    source_ip = normalize_ip(match.group("ip"))
    if not source_ip:
        return None

    http_status = normalize_http_status(match.group("status"))
    if http_status is None:
        return None

    occurred_at = _parse_clf_timestamp(match.group("time"))
    if occurred_at is None:
        return None

    http_method, http_path, http_version = _split_request_line(match.group("request"))
    raw_user = match.group("user")
    username = (
        sanitize_text(raw_user, max_length=MAX_USERNAME_CHARS).strip()
        if raw_user and raw_user != "-"
        else None
    )

    raw_ua = match.group("ua")
    user_agent = (
        sanitize_text(raw_ua, max_length=MAX_USER_AGENT_CHARS).strip()
        if raw_ua and raw_ua != "-"
        else None
    )

    raw_referer = match.group("referer")
    raw_bytes = match.group("bytes")

    has_probe = _contains_exploit_probe(sanitized_line)
    severity_hint: Severity
    if has_probe:
        event_type = "http_waf_alert"
        severity_hint = "critical"
        action = "blocked" if http_status in (400, 403) else "detected"
    elif http_status in (401, 403):
        event_type = "http_auth_failed"
        severity_hint = "high"
        action = "deny"
    elif http_status >= 500:
        event_type = "http_server_error"
        severity_hint = "medium"
        action = "error"
    else:
        event_type = "http_access"
        severity_hint = "low"
        action = "allow"

    meta: dict[str, MetadataScalar] = {}
    if raw_bytes and raw_bytes != "-":
        meta["responseBytes"] = int(raw_bytes)
    if raw_referer and raw_referer != "-":
        meta["referer"] = sanitize_text(raw_referer, max_length=512)
    if http_version:
        meta["httpVersion"] = http_version

    return NormalizedEvent(
        occurred_at=occurred_at,
        source="http_nginx",
        event_type=event_type,
        severity_hint=severity_hint,
        source_ip=source_ip,
        protocol="HTTP",
        username=username or None,
        http_method=http_method,
        http_path=http_path,
        http_status=http_status,
        user_agent=user_agent or None,
        action=action,
        raw_payload=sanitized_line,
        metadata=sanitize_metadata(meta),
    )
