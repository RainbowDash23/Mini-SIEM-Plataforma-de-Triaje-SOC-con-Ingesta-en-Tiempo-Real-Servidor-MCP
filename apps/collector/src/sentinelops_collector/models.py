"""Data models, sanitization helpers, and API contract validation for SentinelOps events."""

from __future__ import annotations

import ipaddress
import math
import re
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any, Literal

MAX_LINE_BYTES = 16_384
MAX_BATCH_SIZE = 200
MAX_RAW_PAYLOAD_CHARS = 8_192
MAX_HTTP_PATH_CHARS = 2_048
MAX_USER_AGENT_CHARS = 512
MAX_USERNAME_CHARS = 128
MAX_EVENT_TYPE_CHARS = 120
MAX_ACTION_CHARS = 64
MAX_PROTOCOL_CHARS = 32
MAX_IP_CHARS = 64

EventSource = Literal["ssh", "http_nginx", "network_firewall", "auth"]
Severity = Literal["low", "medium", "high", "critical"]
MetadataScalar = str | int | float | bool | None

VALID_SOURCES: frozenset[str] = frozenset({"ssh", "http_nginx", "network_firewall", "auth"})
VALID_SEVERITIES: frozenset[str] = frozenset({"low", "medium", "high", "critical"})

# Strictly linear-time regexes (no nested quantifiers, no backtracking)
_ANSI_ESCAPE_RE = re.compile(r"\x1b\[[0-9;?]{0,32}[A-Za-z]")
_CTRL_CHARS_RE = re.compile(r"[\x00-\x08\x0b-\x1f\x7f-\x9f]")
_IP_LITERAL_RE = re.compile(r"^[0-9a-fA-F.:]{3,64}$")
_ISO_DATETIME_RE = re.compile(
    r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,9})?(?:Z|[+-]\d{2}:\d{2})$"
)

ALLOWED_EVENT_KEYS: frozenset[str] = frozenset(
    {
        "occurredAt",
        "source",
        "eventType",
        "severityHint",
        "sourceIp",
        "targetIp",
        "sourcePort",
        "targetPort",
        "protocol",
        "username",
        "httpMethod",
        "httpPath",
        "httpStatus",
        "userAgent",
        "action",
        "rawPayload",
        "metadata",
    }
)


def sanitize_text(value: str, *, max_length: int, preserve_whitespace: bool = False) -> str:
    """Remove NUL bytes, ANSI escapes, and dangerous control chars while keeping forensic text."""
    cleaned = _ANSI_ESCAPE_RE.sub("", value)
    cleaned = cleaned.replace("\x00", "")
    if not preserve_whitespace:
        cleaned = cleaned.replace("\r", " ").replace("\n", " ").replace("\t", " ")
    cleaned = _CTRL_CHARS_RE.sub("", cleaned)
    if len(cleaned) > max_length:
        cleaned = cleaned[:max_length]
    return cleaned


def is_line_within_limit(line: str, max_bytes: int = MAX_LINE_BYTES) -> bool:
    """Return True iff the UTF-8 encoded line does not exceed max_bytes."""
    return len(line.encode("utf-8", errors="replace")) <= max_bytes


def normalize_ip(raw_ip: str | None) -> str | None:
    """Validate and normalize an IPv4/IPv6 literal matching NormalizedEventInputSchema."""
    if raw_ip is None:
        return None
    candidate = sanitize_text(raw_ip, max_length=MAX_IP_CHARS).strip()
    if not candidate or len(candidate) < 3 or len(candidate) > MAX_IP_CHARS:
        return None
    # Strip optional IPv6 brackets or zone identifiers
    if candidate.startswith("[") and candidate.endswith("]"):
        candidate = candidate[1:-1]
    if "%" in candidate:
        candidate = candidate.split("%", 1)[0]
    try:
        parsed = ipaddress.ip_address(candidate)
    except ValueError:
        return None
    normalized = str(parsed)
    if not _IP_LITERAL_RE.match(normalized):
        return None
    return normalized


def normalize_port(value: Any) -> int | None:
    """Parse and validate a TCP/UDP port in 0..65535."""
    if value is None or isinstance(value, bool):
        return None
    try:
        port = int(value)
    except (TypeError, ValueError):
        return None
    if 0 <= port <= 65_535:
        return port
    return None


def normalize_http_status(value: Any) -> int | None:
    """Parse and validate an HTTP status code in 100..599."""
    if value is None or isinstance(value, bool):
        return None
    try:
        code = int(value)
    except (TypeError, ValueError):
        return None
    if 100 <= code <= 599:
        return code
    return None


def format_utc_iso(dt: datetime) -> str:
    """Format a datetime as strict UTC ISO-8601 string accepted by Zod z.string().datetime()."""
    utc_dt = dt.replace(tzinfo=UTC) if dt.tzinfo is None else dt.astimezone(UTC)
    return utc_dt.strftime("%Y-%m-%dT%H:%M:%SZ")


def normalize_timestamp(raw: str | None) -> str | None:
    """Parse an ISO-8601 timestamp string and return canonical UTC ISO-8601 or None."""
    if raw is None:
        return None
    candidate = sanitize_text(raw, max_length=64).strip()
    if not candidate:
        return None
    parse_target = f"{candidate[:-1]}+00:00" if candidate.endswith("Z") else candidate
    try:
        dt = datetime.fromisoformat(parse_target)
    except ValueError:
        return None
    return format_utc_iso(dt)


def sanitize_metadata(raw: dict[str, Any] | None) -> dict[str, MetadataScalar] | None:
    """Sanitize metadata dict to match Record<string, string | number | boolean | null>."""
    if not raw:
        return None
    clean: dict[str, MetadataScalar] = {}
    for key, val in raw.items():
        if not isinstance(key, str):
            continue
        clean_key = sanitize_text(key, max_length=64).strip()
        if not clean_key:
            continue
        if val is None or isinstance(val, bool | int):
            clean[clean_key] = val
        elif isinstance(val, float):
            if math.isfinite(val):
                clean[clean_key] = val
        elif isinstance(val, str):
            clean[clean_key] = sanitize_text(val, max_length=512)
        else:
            clean[clean_key] = sanitize_text(str(val), max_length=512)
    return clean or None


@dataclass(frozen=True, slots=True)
class NormalizedEvent:
    """Canonical event matching packages/shared/src/events.ts NormalizedEventInputSchema."""

    source: EventSource
    event_type: str
    source_ip: str
    raw_payload: str
    occurred_at: str | None = None
    severity_hint: Severity | None = None
    target_ip: str | None = None
    source_port: int | None = None
    target_port: int | None = None
    protocol: str | None = None
    username: str | None = None
    http_method: str | None = None
    http_path: str | None = None
    http_status: int | None = None
    user_agent: str | None = None
    action: str | None = None
    metadata: dict[str, MetadataScalar] | None = None

    def with_sensor_metadata(self, sensor_id: str | None, collector_format: str) -> NormalizedEvent:
        """Return a new NormalizedEvent enriched with sensor metadata without mutating self."""
        merged: dict[str, MetadataScalar] = dict(self.metadata) if self.metadata else {}
        merged["collectorFormat"] = sanitize_text(collector_format, max_length=32)
        if sensor_id:
            clean_sensor = sanitize_text(sensor_id, max_length=128).strip()
            if clean_sensor:
                merged["sensorId"] = clean_sensor
        return NormalizedEvent(
            source=self.source,
            event_type=self.event_type,
            source_ip=self.source_ip,
            raw_payload=self.raw_payload,
            occurred_at=self.occurred_at,
            severity_hint=self.severity_hint,
            target_ip=self.target_ip,
            source_port=self.source_port,
            target_port=self.target_port,
            protocol=self.protocol,
            username=self.username,
            http_method=self.http_method,
            http_path=self.http_path,
            http_status=self.http_status,
            user_agent=self.user_agent,
            action=self.action,
            metadata=merged or None,
        )

    def to_api_dict(self) -> dict[str, Any]:
        """Serialize strictly to the camelCase schema expected by POST /api/v1/events/ingest."""
        payload: dict[str, Any] = {
            "source": self.source,
            "eventType": self.event_type,
            "sourceIp": self.source_ip,
            "rawPayload": self.raw_payload,
        }
        optional_fields: tuple[tuple[str, Any], ...] = (
            ("occurredAt", self.occurred_at),
            ("severityHint", self.severity_hint),
            ("targetIp", self.target_ip),
            ("sourcePort", self.source_port),
            ("targetPort", self.target_port),
            ("protocol", self.protocol),
            ("username", self.username),
            ("httpMethod", self.http_method),
            ("httpPath", self.http_path),
            ("httpStatus", self.http_status),
            ("userAgent", self.user_agent),
            ("action", self.action),
            ("metadata", self.metadata),
        )
        for key, value in optional_fields:
            if value is not None:
                payload[key] = value
        validate_event_contract(payload)
        return payload


def validate_event_contract(event_dict: dict[str, Any]) -> None:
    """Validate an event dict against the strict NormalizedEventInputSchema contract."""
    unknown_keys = set(event_dict.keys()) - ALLOWED_EVENT_KEYS
    if unknown_keys:
        raise ValueError(f"Unknown event keys not allowed by strict schema: {sorted(unknown_keys)}")

    source = event_dict.get("source")
    if source not in VALID_SOURCES:
        raise ValueError(f"Invalid source: {source!r}")

    event_type = event_dict.get("eventType")
    if not isinstance(event_type, str) or not (
        1 <= len(event_type.strip()) <= MAX_EVENT_TYPE_CHARS
    ):
        raise ValueError("Invalid eventType")

    source_ip = event_dict.get("sourceIp")
    if not isinstance(source_ip, str) or not _IP_LITERAL_RE.match(source_ip):
        raise ValueError(f"Invalid sourceIp: {source_ip!r}")

    raw_payload = event_dict.get("rawPayload")
    if not isinstance(raw_payload, str) or not (1 <= len(raw_payload) <= MAX_RAW_PAYLOAD_CHARS):
        raise ValueError("Invalid rawPayload length")

    if "occurredAt" in event_dict:
        occurred_at = event_dict["occurredAt"]
        if not isinstance(occurred_at, str) or not _ISO_DATETIME_RE.match(occurred_at):
            raise ValueError(f"Invalid occurredAt timestamp: {occurred_at!r}")

    if "severityHint" in event_dict and event_dict["severityHint"] not in VALID_SEVERITIES:
        raise ValueError(f"Invalid severityHint: {event_dict['severityHint']!r}")

    if "targetIp" in event_dict:
        target_ip = event_dict["targetIp"]
        if not isinstance(target_ip, str) or not _IP_LITERAL_RE.match(target_ip):
            raise ValueError(f"Invalid targetIp: {target_ip!r}")

    for port_field in ("sourcePort", "targetPort"):
        if port_field in event_dict:
            port = event_dict[port_field]
            if isinstance(port, bool) or not isinstance(port, int) or not (0 <= port <= 65_535):
                raise ValueError(f"Invalid {port_field}: {port!r}")

    if "httpStatus" in event_dict:
        status = event_dict["httpStatus"]
        if isinstance(status, bool) or not isinstance(status, int) or not (100 <= status <= 599):
            raise ValueError(f"Invalid httpStatus: {status!r}")

    if "metadata" in event_dict:
        meta = event_dict["metadata"]
        if not isinstance(meta, dict):
            raise ValueError("metadata must be a dict")
        for k, v in meta.items():
            if not isinstance(k, str):
                raise ValueError("metadata keys must be strings")
            if v is not None and not isinstance(v, str | int | float | bool):
                raise ValueError(f"Invalid metadata value type for {k!r}")
            if isinstance(v, float) and not math.isfinite(v):
                raise ValueError(f"Non-finite float in metadata key {k!r}")


def build_ingest_payload(events: list[NormalizedEvent]) -> dict[str, list[dict[str, Any]]]:
    """Build the strict {events: [...]} request envelope for POST /api/v1/events/ingest."""
    if not events or len(events) > MAX_BATCH_SIZE:
        raise ValueError(f"Batch size must be between 1 and {MAX_BATCH_SIZE}, got {len(events)}")
    return {"events": [event.to_api_dict() for event in events]}
