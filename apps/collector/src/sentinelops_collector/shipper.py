"""Hardened stdlib HTTP batch shipper with bounded retries, Retry-After handling, and fail-fast."""

from __future__ import annotations

import json
import logging
import math
import os
import random
import re
import time
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass
from datetime import UTC, datetime
from email.utils import parsedate_to_datetime
from typing import Any

from sentinelops_collector import __version__
from sentinelops_collector.models import MAX_BATCH_SIZE, NormalizedEvent, build_ingest_payload

logger = logging.getLogger(__name__)

DEFAULT_API_KEY_ENV = "SENTINELOPS_INGEST_API_KEY"
DEFAULT_BATCH_SIZE = 50
DEFAULT_TIMEOUT_SECONDS = 10.0
DEFAULT_MAX_RETRIES = 3
DEFAULT_BASE_BACKOFF_SECONDS = 0.5
DEFAULT_MAX_RETRY_DELAY_SECONDS = 60.0

_ENV_VAR_NAME_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]{0,127}$")
_RETRYABLE_STATUS_CODES: frozenset[int] = frozenset({408, 429, 500, 502, 503, 504})
_RETRY_AFTER_STATUS_CODES: frozenset[int] = frozenset({429, 503})


class CollectorError(Exception):
    """Base error for SentinelOps collector operations."""


class ConfigurationError(CollectorError):
    """Raised on invalid CLI, URL, batch size, or API key environment configuration."""


class ShipperTerminalError(CollectorError):
    """Raised immediately (no retries) on terminal 4xx responses such as 400, 401, 403, 422."""

    def __init__(self, status_code: int, message: str) -> None:
        self.status_code = status_code
        super().__init__(f"Terminal HTTP {status_code}: {message}")


class ShipperRetryExhaustedError(CollectorError):
    """Raised when retryable HTTP/network errors exhaust max_retries."""


class _SecretBox:
    """Opaque holder that prevents accidental secret disclosure in repr/str/tracebacks."""

    __slots__ = ("_value",)

    def __init__(self, value: str) -> None:
        self._value = value

    def reveal(self) -> str:
        return self._value

    def __repr__(self) -> str:
        return "<REDACTED>"

    def __str__(self) -> str:
        return "<REDACTED>"


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Reject HTTP redirects so X-API-Key is never forwarded to a redirected target."""

    def redirect_request(
        self,
        req: urllib.request.Request,
        fp: Any,
        code: int,
        msg: str,
        headers: Any,
        newurl: str,
    ) -> urllib.request.Request | None:
        raise urllib.error.HTTPError(
            req.full_url,
            code,
            f"Redirects are disabled for ingest requests ({msg})",
            headers,
            fp,
        )


@dataclass(frozen=True, slots=True)
class BatchShipResult:
    """Outcome of shipping a single batch of events."""

    status_code: int
    sent_count: int
    ingested_count: int
    alerts_created: int
    alerts_updated: int


@dataclass(frozen=True, slots=True)
class ShipSummary:
    """Aggregated outcome across multiple batches."""

    batches_sent: int
    events_sent: int
    ingested_count: int
    alerts_created: int
    alerts_updated: int


def validate_ingest_url(url: str) -> str:
    """Validate ingest URL scheme (http/https only), hostname presence, and absence of secrets."""
    candidate = url.strip()
    if not candidate or any(ch.isspace() or ord(ch) < 32 for ch in candidate):
        raise ConfigurationError("Ingest URL must be a non-empty URL without whitespace/controls")
    parsed = urllib.parse.urlsplit(candidate)
    if parsed.scheme not in ("http", "https"):
        raise ConfigurationError(
            f"Unsupported URL scheme {parsed.scheme!r}; only 'http' and 'https' are allowed"
        )
    if not parsed.hostname:
        raise ConfigurationError("Ingest URL must include a valid hostname")
    if parsed.username is not None or parsed.password is not None:
        raise ConfigurationError("Ingest URL must not embed credentials")
    return candidate


def validate_batch_size(batch_size: int) -> int:
    """Validate batch size is within 1..200."""
    if isinstance(batch_size, bool) or not isinstance(batch_size, int):
        raise ConfigurationError("batch_size must be an integer")
    if not (1 <= batch_size <= MAX_BATCH_SIZE):
        raise ConfigurationError(f"batch_size must be between 1 and {MAX_BATCH_SIZE}")
    return batch_size


def load_api_key_from_env(
    env_var_name: str = DEFAULT_API_KEY_ENV,
    *,
    env: Mapping[str, str] | None = None,
) -> str:
    """Read the ingest API key strictly from an environment variable."""
    if not _ENV_VAR_NAME_RE.match(env_var_name):
        raise ConfigurationError(f"Invalid API key environment variable name: {env_var_name!r}")
    source = env if env is not None else os.environ
    value = source.get(env_var_name, "").strip()
    if not value:
        raise ConfigurationError(f"Missing ingest API key in environment variable {env_var_name!r}")
    return value


def parse_retry_after(
    header_value: str | None,
    *,
    now: datetime | None = None,
    max_delay: float = DEFAULT_MAX_RETRY_DELAY_SECONDS,
) -> float | None:
    """Parse HTTP Retry-After (delta-seconds or HTTP-date) clamped to [0, max_delay]."""
    if header_value is None:
        return None
    raw = header_value.strip()
    if not raw:
        return None

    try:
        seconds = float(raw)
        if math.isfinite(seconds) and seconds >= 0.0:
            return min(seconds, max_delay)
    except ValueError:
        pass

    try:
        retry_at = parsedate_to_datetime(raw)
    except (TypeError, ValueError, IndexError):
        return None

    if retry_at.tzinfo is None:
        retry_at = retry_at.replace(tzinfo=UTC)
    current = now if now is not None else datetime.now(UTC)
    delta = (retry_at - current).total_seconds()
    return min(max(0.0, delta), max_delay)


class BatchShipper:
    """Stdlib urllib HTTP shipper for SentinelOps POST /api/v1/events/ingest."""

    def __init__(
        self,
        *,
        url: str,
        api_key: str,
        batch_size: int = DEFAULT_BATCH_SIZE,
        timeout: float = DEFAULT_TIMEOUT_SECONDS,
        max_retries: int = DEFAULT_MAX_RETRIES,
        base_backoff: float = DEFAULT_BASE_BACKOFF_SECONDS,
        max_retry_delay: float = DEFAULT_MAX_RETRY_DELAY_SECONDS,
        sleep_fn: Callable[[float], None] = time.sleep,
        jitter_fn: Callable[[float, float], float] = random.uniform,
        opener: urllib.request.OpenerDirector | None = None,
    ) -> None:
        self.url = validate_ingest_url(url)
        cleaned_key = api_key.strip()
        if not cleaned_key:
            raise ConfigurationError("API key must not be empty")
        self._api_key = _SecretBox(cleaned_key)
        self.batch_size = validate_batch_size(batch_size)
        if timeout <= 0 or not math.isfinite(timeout):
            raise ConfigurationError("timeout must be a finite positive number")
        if max_retries < 0 or max_retries > 20:
            raise ConfigurationError("max_retries must be between 0 and 20")
        if base_backoff <= 0 or not math.isfinite(base_backoff):
            raise ConfigurationError("base_backoff must be a finite positive number")
        if max_retry_delay <= 0 or not math.isfinite(max_retry_delay):
            raise ConfigurationError("max_retry_delay must be a finite positive number")

        self.timeout = float(timeout)
        self.max_retries = max_retries
        self.base_backoff = float(base_backoff)
        self.max_retry_delay = float(max_retry_delay)
        self._sleep = sleep_fn
        self._jitter = jitter_fn
        self._opener = (
            opener if opener is not None else urllib.request.build_opener(_NoRedirectHandler())
        )

    def __repr__(self) -> str:
        return (
            f"BatchShipper(url={self.url!r}, batch_size={self.batch_size}, "
            f"timeout={self.timeout}, max_retries={self.max_retries}, api_key=<REDACTED>)"
        )

    def _redact(self, text: str) -> str:
        secret = self._api_key.reveal()
        if secret and secret in text:
            return text.replace(secret, "<REDACTED>")
        return text

    def _compute_backoff(self, attempt: int) -> float:
        exp_delay = min(self.base_backoff * (2**attempt), self.max_retry_delay)
        jitter = max(0.0, self._jitter(0.0, min(exp_delay * 0.25, 1.0)))
        return min(exp_delay + jitter, self.max_retry_delay)

    def _compute_retry_delay(
        self,
        status: int,
        attempt: int,
        retry_after_header: str | None,
    ) -> float:
        if status in _RETRY_AFTER_STATUS_CODES:
            parsed_delay = parse_retry_after(
                retry_after_header,
                max_delay=self.max_retry_delay,
            )
            if parsed_delay is not None:
                return parsed_delay
        return self._compute_backoff(attempt)

    def send_batch(self, events: list[NormalizedEvent]) -> BatchShipResult:
        """Send a single validated batch (1..200 events) with retry/backoff semantics."""
        payload_obj = build_ingest_payload(events)
        body_bytes = json.dumps(payload_obj, separators=(",", ":"), ensure_ascii=False).encode(
            "utf-8"
        )

        last_error_desc = "unknown transport error"

        target_url = validate_ingest_url(self.url)
        for attempt in range(self.max_retries + 1):
            # Scheme is strictly validated to http/https above and redirects are disabled.
            request = urllib.request.Request(  # noqa: S310
                target_url,
                data=body_bytes,
                method="POST",
                headers={
                    "Content-Type": "application/json",
                    "Accept": "application/json",
                    "X-API-Key": self._api_key.reveal(),
                    "User-Agent": f"sentinelops-collector/{__version__}",
                },
            )
            try:
                with self._opener.open(request, timeout=self.timeout) as response:
                    status = int(getattr(response, "status", response.getcode()))
                    raw_body = response.read(65_536)
                    if 200 <= status < 300:
                        return self._parse_success_response(status, len(events), raw_body)
                    # Non-2xx returned without HTTPError
                    last_error_desc = f"Unexpected HTTP status {status}"
                    if not self._is_retryable_status(status):
                        raise ShipperTerminalError(status, last_error_desc)
                    if attempt == self.max_retries:
                        break
                    resp_headers = getattr(response, "headers", None)
                    retry_after_header = resp_headers.get("Retry-After") if resp_headers else None
                    delay = self._compute_retry_delay(status, attempt, retry_after_header)
                    logger.warning(
                        "Ingest returned HTTP %d; retrying in %.2fs (attempt %d/%d)",
                        status,
                        delay,
                        attempt + 1,
                        self.max_retries,
                    )
                    self._sleep(delay)
            except urllib.error.HTTPError as exc:
                status = int(exc.code)
                try:
                    err_snippet = exc.read(512).decode("utf-8", errors="replace").strip()
                except Exception:
                    err_snippet = str(exc.reason)
                finally:
                    exc.close()

                safe_snippet = self._redact(err_snippet or str(exc.reason))
                if not self._is_retryable_status(status):
                    raise ShipperTerminalError(status, safe_snippet) from None

                last_error_desc = f"HTTP {status}: {safe_snippet}"
                if attempt == self.max_retries:
                    break

                retry_after_header = exc.headers.get("Retry-After") if exc.headers else None
                delay = self._compute_retry_delay(status, attempt, retry_after_header)

                logger.warning(
                    "Retryable HTTP %d on ingest; waiting %.2fs (attempt %d/%d)",
                    status,
                    delay,
                    attempt + 1,
                    self.max_retries,
                )
                self._sleep(delay)
            except (urllib.error.URLError, TimeoutError, OSError) as exc:
                safe_reason = self._redact(str(exc))
                last_error_desc = f"Network error: {safe_reason}"
                if attempt == self.max_retries:
                    break
                delay = self._compute_backoff(attempt)
                logger.warning(
                    "Transient transport error (%s); waiting %.2fs (attempt %d/%d)",
                    safe_reason,
                    delay,
                    attempt + 1,
                    self.max_retries,
                )
                self._sleep(delay)

        raise ShipperRetryExhaustedError(
            f"Failed to ship batch of {len(events)} event(s) after {self.max_retries} retries: "
            f"{self._redact(last_error_desc)}"
        )

    def ship_batches(self, events: Iterable[NormalizedEvent]) -> ShipSummary:
        """Buffer an iterable of events into batches of ``self.batch_size`` and ship them."""
        buffer: list[NormalizedEvent] = []
        batches_sent = 0
        events_sent = 0
        ingested_count = 0
        alerts_created = 0
        alerts_updated = 0

        for event in events:
            buffer.append(event)
            if len(buffer) >= self.batch_size:
                result = self.send_batch(buffer)
                batches_sent += 1
                events_sent += result.sent_count
                ingested_count += result.ingested_count
                alerts_created += result.alerts_created
                alerts_updated += result.alerts_updated
                buffer.clear()

        if buffer:
            result = self.send_batch(buffer)
            batches_sent += 1
            events_sent += result.sent_count
            ingested_count += result.ingested_count
            alerts_created += result.alerts_created
            alerts_updated += result.alerts_updated

        return ShipSummary(
            batches_sent=batches_sent,
            events_sent=events_sent,
            ingested_count=ingested_count,
            alerts_created=alerts_created,
            alerts_updated=alerts_updated,
        )

    @staticmethod
    def _is_retryable_status(status: int) -> bool:
        return status in _RETRYABLE_STATUS_CODES or 500 <= status <= 599

    @staticmethod
    def _parse_success_response(status: int, sent_count: int, raw_body: bytes) -> BatchShipResult:
        ingested = sent_count
        created = 0
        updated = 0
        if raw_body:
            try:
                data = json.loads(raw_body.decode("utf-8", errors="replace"))
            except json.JSONDecodeError:
                data = None
            if isinstance(data, dict):
                if isinstance(data.get("ingestedCount"), int):
                    ingested = data["ingestedCount"]
                if isinstance(data.get("alertsCreated"), int):
                    created = data["alertsCreated"]
                if isinstance(data.get("alertsUpdated"), int):
                    updated = data["alertsUpdated"]
        return BatchShipResult(
            status_code=status,
            sent_count=sent_count,
            ingested_count=ingested,
            alerts_created=created,
            alerts_updated=updated,
        )
