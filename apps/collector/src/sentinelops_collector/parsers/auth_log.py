"""Linear-time parser for Linux auth.log (sshd, sudo, su) telemetry."""

from __future__ import annotations

import logging
import re
from datetime import UTC, datetime

from sentinelops_collector.models import (
    MAX_LINE_BYTES,
    MAX_RAW_PAYLOAD_CHARS,
    MAX_USERNAME_CHARS,
    MetadataScalar,
    NormalizedEvent,
    format_utc_iso,
    is_line_within_limit,
    normalize_ip,
    normalize_port,
    normalize_timestamp,
    sanitize_metadata,
    sanitize_text,
)

logger = logging.getLogger(__name__)

PRIVILEGED_ACCOUNTS: frozenset[str] = frozenset({"root", "admin", "svc-backup", "secops-admin"})

_MONTHS: dict[str, int] = {
    "Jan": 1,
    "Feb": 2,
    "Mar": 3,
    "Apr": 4,
    "May": 5,
    "Jun": 6,
    "Jul": 7,
    "Aug": 8,
    "Sep": 9,
    "Oct": 10,
    "Nov": 11,
    "Dec": 12,
}

# Strictly linear-time anchored regexes (disjoint character classes, bounded quantifiers)
_ISO_SYSLOG_RE = re.compile(
    r"^(?P<iso>\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,6})?(?:Z|[+-]\d{2}:\d{2}))"
    r" (?P<host>[^\s]{1,128}) (?P<proc>[A-Za-z0-9_.-]{1,64})"
    r"(?:\[(?P<pid>\d{1,10})\])?: (?P<msg>.+)$"
)

_BSD_SYSLOG_RE = re.compile(
    r"^(?P<month>Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec) {1,2}"
    r"(?P<day>\d{1,2}) (?P<hour>\d{2}):(?P<minute>\d{2}):(?P<second>\d{2})"
    r" (?P<host>[^\s]{1,128}) (?P<proc>[A-Za-z0-9_.-]{1,64})"
    r"(?:\[(?P<pid>\d{1,10})\])?: (?P<msg>.+)$"
)

_SSH_FAILED_RE = re.compile(
    r"^Failed (?P<method>[A-Za-z0-9_/-]{1,32}) for (?:invalid user )?(?P<user>[^\s]{1,128})"
    r" from (?P<ip>[0-9a-fA-F.:]{3,64}) port (?P<port>\d{1,5})(?: |$)"
)

_SSH_INVALID_USER_RE = re.compile(
    r"^Invalid user (?P<user>[^\s]{1,128}) from (?P<ip>[0-9a-fA-F.:]{3,64})"
    r"(?: port (?P<port>\d{1,5}))?(?: |$)"
)

_SSH_ACCEPTED_RE = re.compile(
    r"^Accepted (?P<method>[A-Za-z0-9_/-]{1,32}) for (?P<user>[^\s]{1,128})"
    r" from (?P<ip>[0-9a-fA-F.:]{3,64}) port (?P<port>\d{1,5})(?: |$)"
)

_SU_SESSION_RE = re.compile(
    r"^pam_unix\(su(?:-l)?:session\): session opened for user (?P<target>[A-Za-z0-9_.-]{1,128})"
    r"(?:\(uid=\d{1,10}\))? by (?P<actor>[A-Za-z0-9_.-]{0,128})\(uid=\d{1,10}\)"
)

_SU_FAILED_RE = re.compile(
    r"^FAILED su for (?P<target>[A-Za-z0-9_.-]{1,128}) by (?P<actor>[A-Za-z0-9_.-]{1,128})"
)

_RHOST_RE = re.compile(r"\brhost=(?P<ip>[0-9a-fA-F.:]{3,64})\b", re.IGNORECASE)
_FROM_IP_RE = re.compile(r"\bfrom (?P<ip>[0-9a-fA-F.:]{3,64})\b", re.IGNORECASE)


def _parse_syslog_header(
    line: str, reference_year: int | None
) -> tuple[str | None, str, str, str | None, str] | None:
    iso_match = _ISO_SYSLOG_RE.match(line)
    if iso_match:
        return (
            normalize_timestamp(iso_match.group("iso")),
            iso_match.group("host"),
            iso_match.group("proc").lower(),
            iso_match.group("pid"),
            iso_match.group("msg"),
        )

    bsd_match = _BSD_SYSLOG_RE.match(line)
    if bsd_match:
        year = reference_year if reference_year is not None else datetime.now(UTC).year
        month = _MONTHS[bsd_match.group("month")]
        day = int(bsd_match.group("day"))
        hour = int(bsd_match.group("hour"))
        minute = int(bsd_match.group("minute"))
        second = int(bsd_match.group("second"))
        try:
            dt = datetime(year, month, day, hour, minute, second, tzinfo=UTC)
        except ValueError:
            return None
        return (
            format_utc_iso(dt),
            bsd_match.group("host"),
            bsd_match.group("proc").lower(),
            bsd_match.group("pid"),
            bsd_match.group("msg"),
        )

    return None


def _extract_ip_or_local(message: str) -> str:
    for pattern in (_RHOST_RE, _FROM_IP_RE):
        match = pattern.search(message)
        if match:
            ip = normalize_ip(match.group("ip"))
            if ip:
                return ip
    return "127.0.0.1"


def _parse_sshd_message(
    *,
    occurred_at: str | None,
    host: str,
    pid: str | None,
    msg: str,
    raw_payload: str,
) -> NormalizedEvent | None:
    failed = _SSH_FAILED_RE.match(msg)
    if failed:
        ip = normalize_ip(failed.group("ip"))
        if not ip:
            return None
        username = sanitize_text(failed.group("user"), max_length=MAX_USERNAME_CHARS).strip()
        meta: dict[str, MetadataScalar] = {
            "host": host,
            "process": "sshd",
            "authMethod": failed.group("method"),
        }
        if pid:
            meta["pid"] = int(pid)
        return NormalizedEvent(
            occurred_at=occurred_at,
            source="ssh",
            event_type="ssh_auth_failed",
            severity_hint="high",
            source_ip=ip,
            source_port=normalize_port(failed.group("port")),
            target_port=22,
            protocol="TCP",
            username=username or None,
            action="deny",
            raw_payload=raw_payload,
            metadata=sanitize_metadata(meta),
        )

    invalid = _SSH_INVALID_USER_RE.match(msg)
    if invalid:
        ip = normalize_ip(invalid.group("ip"))
        if not ip:
            return None
        username = sanitize_text(invalid.group("user"), max_length=MAX_USERNAME_CHARS).strip()
        meta = {"host": host, "process": "sshd", "invalidUser": True}
        if pid:
            meta["pid"] = int(pid)
        return NormalizedEvent(
            occurred_at=occurred_at,
            source="ssh",
            event_type="ssh_auth_failed",
            severity_hint="medium",
            source_ip=ip,
            source_port=normalize_port(invalid.group("port")),
            target_port=22,
            protocol="TCP",
            username=username or None,
            action="deny",
            raw_payload=raw_payload,
            metadata=sanitize_metadata(meta),
        )

    accepted = _SSH_ACCEPTED_RE.match(msg)
    if accepted:
        ip = normalize_ip(accepted.group("ip"))
        if not ip:
            return None
        username = sanitize_text(accepted.group("user"), max_length=MAX_USERNAME_CHARS).strip()
        meta = {
            "host": host,
            "process": "sshd",
            "authMethod": accepted.group("method"),
        }
        if pid:
            meta["pid"] = int(pid)
        return NormalizedEvent(
            occurred_at=occurred_at,
            source="ssh",
            event_type="ssh_auth_success",
            severity_hint="low",
            source_ip=ip,
            source_port=normalize_port(accepted.group("port")),
            target_port=22,
            protocol="TCP",
            username=username or None,
            action="allow",
            raw_payload=raw_payload,
            metadata=sanitize_metadata(meta),
        )

    return None


def _parse_sudo_message(
    *,
    occurred_at: str | None,
    host: str,
    pid: str | None,
    msg: str,
    raw_payload: str,
) -> NormalizedEvent | None:
    actor_raw, sep, details = msg.partition(" : ")
    if not sep:
        return None
    actor = sanitize_text(actor_raw, max_length=MAX_USERNAME_CHARS).strip()
    if not actor:
        return None

    fields: dict[str, str] = {}
    notes: list[str] = []
    for part in details.split(";"):
        segment = part.strip()
        if not segment:
            continue
        key, eq, value = segment.partition("=")
        if eq:
            fields[key.strip().upper()] = value.strip()
        else:
            notes.append(segment)

    target_user = sanitize_text(fields.get("USER", ""), max_length=MAX_USERNAME_CHARS).strip()
    command = sanitize_text(fields.get("COMMAND", ""), max_length=512).strip()
    source_ip = _extract_ip_or_local(details)

    command_lower = command.lower()
    details_lower = details.lower()
    is_shadow_access = "/etc/shadow" in command_lower or "/etc/gshadow" in command_lower
    is_failed_sudo = (
        "not in sudoers" in details_lower
        or "incorrect password" in details_lower
        or "command not allowed" in details_lower
    )

    if actor in PRIVILEGED_ACCOUNTS:
        effective_user = actor
    elif target_user in PRIVILEGED_ACCOUNTS:
        effective_user = target_user
    else:
        effective_user = actor

    if is_shadow_access:
        event_type = "shadow_file_access"
        severity = "critical"
        action = "sudo_exec"
    elif is_failed_sudo or effective_user in PRIVILEGED_ACCOUNTS:
        event_type = "sudo_escalation_anomaly"
        severity = "critical"
        action = "deny" if is_failed_sudo else "privilege_escalation"
    else:
        event_type = "sudo_command"
        severity = "low"
        action = "allow"

    meta: dict[str, MetadataScalar] = {
        "host": host,
        "process": "sudo",
        "sudoActor": actor,
    }
    if target_user:
        meta["targetUser"] = target_user
    if command:
        meta["command"] = command
    if "TTY" in fields:
        meta["tty"] = fields["TTY"]
    if "PWD" in fields:
        meta["pwd"] = fields["PWD"]
    if notes:
        meta["reason"] = "; ".join(notes)[:256]
    if pid:
        meta["pid"] = int(pid)

    return NormalizedEvent(
        occurred_at=occurred_at,
        source="auth",
        event_type=event_type,
        severity_hint=severity,
        source_ip=source_ip,
        protocol="LOCAL",
        username=effective_user,
        action=action,
        raw_payload=raw_payload,
        metadata=sanitize_metadata(meta),
    )


def _parse_su_message(
    *,
    occurred_at: str | None,
    host: str,
    pid: str | None,
    msg: str,
    raw_payload: str,
) -> NormalizedEvent | None:
    source_ip = _extract_ip_or_local(msg)
    opened = _SU_SESSION_RE.match(msg)
    if opened:
        target = sanitize_text(opened.group("target"), max_length=MAX_USERNAME_CHARS).strip()
        actor = sanitize_text(opened.group("actor"), max_length=MAX_USERNAME_CHARS).strip()
        is_priv = target in PRIVILEGED_ACCOUNTS or actor in PRIVILEGED_ACCOUNTS
        username = target if target in PRIVILEGED_ACCOUNTS else (actor or target)
        meta: dict[str, MetadataScalar] = {
            "host": host,
            "process": "su",
            "targetUser": target,
        }
        if actor:
            meta["actor"] = actor
        if pid:
            meta["pid"] = int(pid)
        return NormalizedEvent(
            occurred_at=occurred_at,
            source="auth",
            event_type="sudo_escalation_anomaly" if is_priv else "su_session_opened",
            severity_hint="critical" if is_priv else "low",
            source_ip=source_ip,
            protocol="LOCAL",
            username=username or None,
            action="privilege_escalation" if is_priv else "allow",
            raw_payload=raw_payload,
            metadata=sanitize_metadata(meta),
        )

    failed = _SU_FAILED_RE.match(msg)
    if failed:
        target = sanitize_text(failed.group("target"), max_length=MAX_USERNAME_CHARS).strip()
        actor = sanitize_text(failed.group("actor"), max_length=MAX_USERNAME_CHARS).strip()
        username = target if target in PRIVILEGED_ACCOUNTS else actor
        meta = {
            "host": host,
            "process": "su",
            "targetUser": target,
            "actor": actor,
        }
        if pid:
            meta["pid"] = int(pid)
        return NormalizedEvent(
            occurred_at=occurred_at,
            source="auth",
            event_type="sudo_escalation_anomaly",
            severity_hint="critical",
            source_ip=source_ip,
            protocol="LOCAL",
            username=username or None,
            action="deny",
            raw_payload=raw_payload,
            metadata=sanitize_metadata(meta),
        )

    return None


def parse_auth_line(line: str, *, reference_year: int | None = None) -> NormalizedEvent | None:
    """Parse a single Linux auth.log line (sshd, sudo, su) into a NormalizedEvent."""
    if not line or not line.strip():
        return None
    if not is_line_within_limit(line, MAX_LINE_BYTES):
        logger.warning("Skipping oversized auth.log line (> %d bytes)", MAX_LINE_BYTES)
        return None

    sanitized_line = sanitize_text(line, max_length=MAX_RAW_PAYLOAD_CHARS).strip()
    if not sanitized_line:
        return None

    header = _parse_syslog_header(sanitized_line, reference_year)
    if header is None:
        return None

    occurred_at, host, proc, pid, msg = header
    if proc == "sshd":
        return _parse_sshd_message(
            occurred_at=occurred_at,
            host=host,
            pid=pid,
            msg=msg,
            raw_payload=sanitized_line,
        )
    if proc == "sudo":
        return _parse_sudo_message(
            occurred_at=occurred_at,
            host=host,
            pid=pid,
            msg=msg,
            raw_payload=sanitized_line,
        )
    if proc == "su":
        return _parse_su_message(
            occurred_at=occurred_at,
            host=host,
            pid=pid,
            msg=msg,
            raw_payload=sanitized_line,
        )
    return None
