"""Parser and normalizer for structured JSONL security telemetry (firewall, Windows, sensors)."""

from __future__ import annotations

import json
import logging
from typing import Any, cast

from sentinelops_collector.models import (
    MAX_ACTION_CHARS,
    MAX_EVENT_TYPE_CHARS,
    MAX_HTTP_PATH_CHARS,
    MAX_LINE_BYTES,
    MAX_PROTOCOL_CHARS,
    MAX_RAW_PAYLOAD_CHARS,
    MAX_USER_AGENT_CHARS,
    MAX_USERNAME_CHARS,
    VALID_SEVERITIES,
    VALID_SOURCES,
    EventSource,
    NormalizedEvent,
    Severity,
    is_line_within_limit,
    normalize_http_status,
    normalize_ip,
    normalize_port,
    normalize_timestamp,
    sanitize_metadata,
    sanitize_text,
)

logger = logging.getLogger(__name__)

_SOURCE_ALIASES: dict[str, EventSource] = {
    "ssh": "ssh",
    "sshd": "ssh",
    "http_nginx": "http_nginx",
    "nginx": "http_nginx",
    "apache": "http_nginx",
    "http": "http_nginx",
    "waf": "http_nginx",
    "network_firewall": "network_firewall",
    "firewall": "network_firewall",
    "iptables": "network_firewall",
    "nftables": "network_firewall",
    "netfilter": "network_firewall",
    "pfsense": "network_firewall",
    "auth": "auth",
    "linux_auth": "auth",
    "windows": "auth",
    "windows_security": "auth",
    "windows_eventlog": "auth",
    "iam": "auth",
    "edr": "auth",
}

_SEVERITY_ALIASES: dict[str, Severity] = {
    "low": "low",
    "info": "low",
    "informational": "low",
    "medium": "medium",
    "warn": "medium",
    "warning": "medium",
    "high": "high",
    "error": "high",
    "critical": "critical",
    "crit": "critical",
    "fatal": "critical",
}

_WINDOWS_EVENT_ID_MAP: dict[int, tuple[EventSource, str, Severity]] = {
    4624: ("auth", "windows_logon_success", "low"),
    4625: ("auth", "windows_logon_failed", "high"),
    4672: ("auth", "sudo_escalation_anomaly", "critical"),
    4728: ("auth", "iam_policy_tamper", "critical"),
    5157: ("network_firewall", "firewall_drop", "medium"),
}

_CONSUMED_KEYS: frozenset[str] = frozenset(
    {
        "occurredAt",
        "occurred_at",
        "timestamp",
        "time",
        "@timestamp",
        "TimeCreated",
        "source",
        "category",
        "sensor_type",
        "eventType",
        "event_type",
        "type",
        "EventID",
        "severityHint",
        "severity_hint",
        "severity",
        "level",
        "sourceIp",
        "source_ip",
        "srcIp",
        "src_ip",
        "client_ip",
        "IpAddress",
        "targetIp",
        "target_ip",
        "dstIp",
        "dst_ip",
        "dest_ip",
        "destination_ip",
        "destinationIp",
        "sourcePort",
        "source_port",
        "srcPort",
        "src_port",
        "targetPort",
        "target_port",
        "dstPort",
        "dst_port",
        "dest_port",
        "destinationPort",
        "destination_port",
        "protocol",
        "proto",
        "username",
        "user",
        "account",
        "TargetUserName",
        "httpMethod",
        "http_method",
        "method",
        "httpPath",
        "http_path",
        "path",
        "uri",
        "httpStatus",
        "http_status",
        "status",
        "status_code",
        "userAgent",
        "user_agent",
        "action",
        "rawPayload",
        "raw_payload",
        "metadata",
    }
)


def _first_present(record: dict[str, Any], keys: tuple[str, ...]) -> Any:
    for key in keys:
        if key in record and record[key] is not None:
            return record[key]
    return None


def _resolve_source(record: dict[str, Any], win_event_id: int | None) -> EventSource | None:
    raw = _first_present(record, ("source", "category", "sensor_type"))
    if isinstance(raw, str):
        key = sanitize_text(raw, max_length=64).strip().lower()
        if key in VALID_SOURCES:
            return cast(EventSource, key)
        if key in _SOURCE_ALIASES:
            return _SOURCE_ALIASES[key]
    if win_event_id is not None and win_event_id in _WINDOWS_EVENT_ID_MAP:
        return _WINDOWS_EVENT_ID_MAP[win_event_id][0]
    if _first_present(record, ("targetPort", "dst_port", "destinationPort", "destination_port")):
        return "network_firewall"
    return None


def _resolve_severity(record: dict[str, Any], win_event_id: int | None) -> Severity | None:
    raw = _first_present(record, ("severityHint", "severity_hint", "severity", "level"))
    if isinstance(raw, str):
        key = sanitize_text(raw, max_length=32).strip().lower()
        if key in VALID_SEVERITIES:
            return cast(Severity, key)
        if key in _SEVERITY_ALIASES:
            return _SEVERITY_ALIASES[key]
    if win_event_id is not None and win_event_id in _WINDOWS_EVENT_ID_MAP:
        return _WINDOWS_EVENT_ID_MAP[win_event_id][2]
    return None


def _resolve_event_type(
    record: dict[str, Any],
    source: EventSource,
    action: str | None,
    win_event_id: int | None,
) -> str | None:
    raw = _first_present(record, ("eventType", "event_type", "type"))
    if isinstance(raw, str):
        cleaned = sanitize_text(raw, max_length=MAX_EVENT_TYPE_CHARS).strip()
        if cleaned:
            return cleaned
    if win_event_id is not None and win_event_id in _WINDOWS_EVENT_ID_MAP:
        return _WINDOWS_EVENT_ID_MAP[win_event_id][1]
    if source == "network_firewall" and action:
        action_lower = action.lower()
        if action_lower in ("drop", "deny", "block", "blocked", "reject"):
            return "firewall_drop"
        if "syn" in action_lower or "probe" in action_lower or "scan" in action_lower:
            return "firewall_syn_probe"
    return None


def parse_jsonl_line(line: str) -> NormalizedEvent | None:
    """Parse and normalize a single JSONL record into a strict NormalizedEvent."""
    if not line or not line.strip():
        return None
    if not is_line_within_limit(line, MAX_LINE_BYTES):
        logger.warning("Skipping oversized JSONL line (> %d bytes)", MAX_LINE_BYTES)
        return None

    sanitized_line = sanitize_text(line, max_length=MAX_RAW_PAYLOAD_CHARS).strip()
    if not sanitized_line:
        return None

    try:
        parsed = json.loads(sanitized_line)
    except json.JSONDecodeError:
        logger.warning("Skipping malformed JSONL line")
        return None

    if not isinstance(parsed, dict):
        logger.warning("Skipping JSONL line that is not a JSON object")
        return None

    raw_win_id = parsed.get("EventID")
    win_event_id: int | None = None
    if isinstance(raw_win_id, int) and not isinstance(raw_win_id, bool):
        win_event_id = raw_win_id
    elif isinstance(raw_win_id, str) and raw_win_id.isdigit():
        win_event_id = int(raw_win_id)

    source_ip_raw = _first_present(
        parsed, ("sourceIp", "source_ip", "srcIp", "src_ip", "client_ip", "IpAddress")
    )
    source_ip = normalize_ip(str(source_ip_raw)) if source_ip_raw is not None else None
    if not source_ip:
        return None

    source = _resolve_source(parsed, win_event_id)
    if source is None:
        return None

    raw_action = parsed.get("action")
    action = (
        sanitize_text(str(raw_action), max_length=MAX_ACTION_CHARS).strip()
        if isinstance(raw_action, str) and raw_action.strip()
        else None
    )

    event_type = _resolve_event_type(parsed, source, action, win_event_id)
    if not event_type:
        return None

    target_ip_raw = _first_present(
        parsed,
        ("targetIp", "target_ip", "dstIp", "dst_ip", "dest_ip", "destination_ip", "destinationIp"),
    )
    target_ip = normalize_ip(str(target_ip_raw)) if target_ip_raw is not None else None

    source_port = normalize_port(
        _first_present(parsed, ("sourcePort", "source_port", "srcPort", "src_port"))
    )
    target_port = normalize_port(
        _first_present(
            parsed,
            (
                "targetPort",
                "target_port",
                "dstPort",
                "dst_port",
                "dest_port",
                "destinationPort",
                "destination_port",
            ),
        )
    )

    raw_proto = _first_present(parsed, ("protocol", "proto"))
    protocol = (
        sanitize_text(str(raw_proto), max_length=MAX_PROTOCOL_CHARS).strip().upper()
        if isinstance(raw_proto, str) and raw_proto.strip()
        else None
    )

    raw_user = _first_present(parsed, ("username", "user", "account", "TargetUserName"))
    username = (
        sanitize_text(str(raw_user), max_length=MAX_USERNAME_CHARS).strip()
        if isinstance(raw_user, str) and raw_user.strip()
        else None
    )

    raw_method = _first_present(parsed, ("httpMethod", "http_method", "method"))
    http_method = (
        sanitize_text(str(raw_method), max_length=16).strip().upper()
        if isinstance(raw_method, str) and raw_method.strip()
        else None
    )

    raw_path = _first_present(parsed, ("httpPath", "http_path", "path", "uri"))
    http_path = (
        sanitize_text(str(raw_path), max_length=MAX_HTTP_PATH_CHARS)
        if isinstance(raw_path, str) and raw_path
        else None
    )

    http_status = normalize_http_status(
        _first_present(parsed, ("httpStatus", "http_status", "status", "status_code"))
    )

    raw_ua = _first_present(parsed, ("userAgent", "user_agent"))
    user_agent = (
        sanitize_text(str(raw_ua), max_length=MAX_USER_AGENT_CHARS).strip()
        if isinstance(raw_ua, str) and raw_ua.strip()
        else None
    )

    raw_ts = _first_present(
        parsed, ("occurredAt", "occurred_at", "timestamp", "time", "@timestamp", "TimeCreated")
    )
    occurred_at = normalize_timestamp(str(raw_ts)) if isinstance(raw_ts, str) else None

    raw_payload_field = _first_present(parsed, ("rawPayload", "raw_payload"))
    if isinstance(raw_payload_field, str) and raw_payload_field.strip():
        raw_payload = sanitize_text(raw_payload_field, max_length=MAX_RAW_PAYLOAD_CHARS).strip()
    else:
        raw_payload = sanitized_line

    if not raw_payload:
        return None

    merged_meta: dict[str, Any] = {}
    existing_meta = parsed.get("metadata")
    if isinstance(existing_meta, dict):
        merged_meta.update(existing_meta)
    if win_event_id is not None:
        merged_meta.setdefault("windowsEventId", win_event_id)

    for key, val in parsed.items():
        if key in _CONSUMED_KEYS:
            continue
        if val is None or isinstance(val, str | int | float | bool):
            merged_meta.setdefault(key, val)

    return NormalizedEvent(
        occurred_at=occurred_at,
        source=source,
        event_type=event_type,
        severity_hint=_resolve_severity(parsed, win_event_id),
        source_ip=source_ip,
        target_ip=target_ip,
        source_port=source_port,
        target_port=target_port,
        protocol=protocol or None,
        username=username or None,
        http_method=http_method or None,
        http_path=http_path or None,
        http_status=http_status,
        user_agent=user_agent or None,
        action=action or None,
        raw_payload=raw_payload,
        metadata=sanitize_metadata(merged_meta),
    )
