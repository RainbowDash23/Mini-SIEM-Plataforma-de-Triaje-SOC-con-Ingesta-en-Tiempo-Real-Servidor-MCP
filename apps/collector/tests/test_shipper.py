"""Tests for BatchShipper: batching, Retry-After, backoff, fail-fast, and secret redaction."""

from __future__ import annotations

import io
import json
import logging
import urllib.error
import urllib.request
from datetime import UTC, datetime, timedelta
from email.message import Message
from email.utils import format_datetime
from typing import Any

import pytest

from sentinelops_collector.models import NormalizedEvent
from sentinelops_collector.shipper import (
    BatchShipper,
    ConfigurationError,
    ShipperRetryExhaustedError,
    ShipperTerminalError,
    load_api_key_from_env,
    parse_retry_after,
    validate_batch_size,
    validate_ingest_url,
)


def _sample_event(idx: int = 1) -> NormalizedEvent:
    return NormalizedEvent(
        occurred_at="2026-12-09T14:20:00Z",
        source="ssh",
        event_type="ssh_auth_failed",
        severity_hint="high",
        source_ip="198.51.100.77",
        target_port=22,
        username="root",
        raw_payload=f"sshd[{idx}]: Failed password for root from 198.51.100.77",
    )


class _FakeResponse:
    def __init__(self, status: int, body: dict[str, Any]) -> None:
        self.status = status
        self._raw = json.dumps(body).encode("utf-8")

    def read(self, _amt: int | None = None) -> bytes:
        return self._raw

    def getcode(self) -> int:
        return self.status

    def __enter__(self) -> _FakeResponse:
        return self

    def __exit__(self, *_args: object) -> None:
        return None


class _FakeOpener:
    def __init__(self, outcomes: list[Any]) -> None:
        self._outcomes = list(outcomes)
        self.requests: list[urllib.request.Request] = []

    def open(self, request: urllib.request.Request, timeout: float = 0.0) -> Any:
        self.requests.append(request)
        if not self._outcomes:
            raise AssertionError("No more fake outcomes configured")
        outcome = self._outcomes.pop(0)
        if isinstance(outcome, BaseException):
            raise outcome
        return outcome


def _http_error(
    code: int,
    body: str = "error",
    headers: dict[str, str] | None = None,
) -> urllib.error.HTTPError:
    msg = Message()
    if headers:
        for k, v in headers.items():
            msg[k] = v
    return urllib.error.HTTPError(
        url="http://127.0.0.1:4000/api/v1/events/ingest",
        code=code,
        msg=f"HTTP {code}",
        hdrs=msg,
        fp=io.BytesIO(body.encode("utf-8")),
    )


@pytest.mark.parametrize(
    "bad_url",
    [
        "",
        "file:///etc/passwd",
        "ftp://example.com/ingest",
        "http:///no-host",
        "http://user:pass@127.0.0.1:4000/api/v1/events/ingest",
        "http://127.0.0.1:4000/api/v1/events/ingest\r\nX-Injected: 1",
    ],
)
def test_validate_ingest_url_rejects_unsafe_urls(bad_url: str) -> None:
    with pytest.raises(ConfigurationError):
        validate_ingest_url(bad_url)


def test_validate_batch_size_and_env_key() -> None:
    assert validate_batch_size(1) == 1
    assert validate_batch_size(200) == 200
    for invalid in (0, -5, 201, True):
        with pytest.raises(ConfigurationError):
            validate_batch_size(invalid)  # type: ignore[arg-type]

    assert load_api_key_from_env("MY_KEY", env={"MY_KEY": "secret-val"}) == "secret-val"
    with pytest.raises(ConfigurationError):
        load_api_key_from_env("MISSING_KEY", env={})
    with pytest.raises(ConfigurationError):
        load_api_key_from_env("BAD-ENV-NAME", env={})


def test_parse_retry_after_seconds_and_http_date() -> None:
    assert parse_retry_after("7", max_delay=60.0) == 7.0
    assert parse_retry_after("120", max_delay=60.0) == 60.0
    assert parse_retry_after("invalid") is None

    now = datetime(2026, 12, 9, 14, 0, 0, tzinfo=UTC)
    target = format_datetime(now + timedelta(seconds=15), usegmt=True)
    assert parse_retry_after(target, now=now, max_delay=60.0) == pytest.approx(15.0, abs=0.5)


def test_shipper_batches_events_and_sends_strict_envelope() -> None:
    opener = _FakeOpener(
        [
            _FakeResponse(
                202, {"accepted": True, "ingestedCount": 2, "alertsCreated": 0, "alertsUpdated": 0}
            ),
            _FakeResponse(
                202, {"accepted": True, "ingestedCount": 2, "alertsCreated": 1, "alertsUpdated": 0}
            ),
            _FakeResponse(
                202, {"accepted": True, "ingestedCount": 1, "alertsCreated": 0, "alertsUpdated": 1}
            ),
        ]
    )
    shipper = BatchShipper(
        url="http://127.0.0.1:4000/api/v1/events/ingest",
        api_key="super-secret-ingest-key-999",
        batch_size=2,
        opener=opener,  # type: ignore[arg-type]
    )

    summary = shipper.ship_batches([_sample_event(i) for i in range(5)])
    assert summary.batches_sent == 3
    assert summary.events_sent == 5
    assert summary.ingested_count == 5
    assert summary.alerts_created == 1
    assert summary.alerts_updated == 1

    sizes = [len(json.loads(req.data.decode("utf-8"))["events"]) for req in opener.requests]  # type: ignore[union-attr]
    assert sizes == [2, 2, 1]
    assert opener.requests[0].get_header("X-api-key") == "super-secret-ingest-key-999"


def test_shipper_respects_retry_after_on_429() -> None:
    sleeps: list[float] = []
    opener = _FakeOpener(
        [
            _http_error(429, "rate limited", headers={"Retry-After": "4"}),
            _FakeResponse(
                202, {"accepted": True, "ingestedCount": 1, "alertsCreated": 0, "alertsUpdated": 0}
            ),
        ]
    )
    shipper = BatchShipper(
        url="http://127.0.0.1:4000/api/v1/events/ingest",
        api_key="test-key-429",
        max_retries=2,
        sleep_fn=sleeps.append,
        jitter_fn=lambda _a, _b: 0.0,
        opener=opener,  # type: ignore[arg-type]
    )

    result = shipper.send_batch([_sample_event()])
    assert result.status_code == 202
    assert len(opener.requests) == 2
    assert sleeps == [4.0]


def test_shipper_respects_retry_after_and_clamp_on_503() -> None:
    sleeps: list[float] = []
    opener = _FakeOpener(
        [
            _http_error(503, "maintenance", headers={"Retry-After": "3"}),
            _http_error(503, "overloaded", headers={"Retry-After": "120"}),
            _FakeResponse(
                202, {"accepted": True, "ingestedCount": 1, "alertsCreated": 0, "alertsUpdated": 0}
            ),
        ]
    )
    shipper = BatchShipper(
        url="http://127.0.0.1:4000/api/v1/events/ingest",
        api_key="test-key-503",
        max_retries=2,
        max_retry_delay=10.0,
        sleep_fn=sleeps.append,
        jitter_fn=lambda _a, _b: 0.0,
        opener=opener,  # type: ignore[arg-type]
    )

    result = shipper.send_batch([_sample_event()])
    assert result.status_code == 202
    assert len(opener.requests) == 3
    assert sleeps == [3.0, 10.0]


def test_shipper_retries_5xx_and_network_errors_then_stops_at_max_retries() -> None:
    sleeps: list[float] = []
    opener = _FakeOpener(
        [
            _http_error(503, "unavailable"),
            urllib.error.URLError("connection reset"),
            _http_error(502, "bad gateway"),
        ]
    )
    shipper = BatchShipper(
        url="http://127.0.0.1:4000/api/v1/events/ingest",
        api_key="test-key-5xx",
        max_retries=2,
        base_backoff=0.5,
        sleep_fn=sleeps.append,
        jitter_fn=lambda _a, _b: 0.0,
        opener=opener,  # type: ignore[arg-type]
    )

    with pytest.raises(ShipperRetryExhaustedError):
        shipper.send_batch([_sample_event()])

    assert len(opener.requests) == 3
    assert sleeps == [0.5, 1.0]


@pytest.mark.parametrize("status_code", [400, 401, 403, 422])
def test_shipper_fails_fast_without_retries_on_terminal_4xx(status_code: int) -> None:
    sleeps: list[float] = []
    opener = _FakeOpener([_http_error(status_code, "terminal error")])
    shipper = BatchShipper(
        url="http://127.0.0.1:4000/api/v1/events/ingest",
        api_key="test-key-terminal",
        max_retries=3,
        sleep_fn=sleeps.append,
        opener=opener,  # type: ignore[arg-type]
    )

    with pytest.raises(ShipperTerminalError) as exc_info:
        shipper.send_batch([_sample_event()])

    assert exc_info.value.status_code == status_code
    assert len(opener.requests) == 1
    assert sleeps == []


def test_api_key_never_leaks_in_repr_logs_or_errors(caplog: pytest.LogCaptureFixture) -> None:
    secret = "SENTINEL_TOP_SECRET_API_KEY_DO_NOT_LEAK_7741"
    opener = _FakeOpener(
        [
            _http_error(500, f"server echoed {secret}"),
            _http_error(401, f"rejected key {secret}"),
        ]
    )
    shipper = BatchShipper(
        url="http://127.0.0.1:4000/api/v1/events/ingest",
        api_key=secret,
        max_retries=2,
        sleep_fn=lambda _s: None,
        jitter_fn=lambda _a, _b: 0.0,
        opener=opener,  # type: ignore[arg-type]
    )

    assert secret not in repr(shipper)
    assert secret not in str(shipper)

    with caplog.at_level(logging.DEBUG), pytest.raises(ShipperTerminalError) as exc_info:
        shipper.send_batch([_sample_event()])

    assert secret not in str(exc_info.value)
    assert secret not in caplog.text


def test_no_redirect_handler_blocks_302_without_forwarding_key() -> None:
    from sentinelops_collector.shipper import _NoRedirectHandler

    handler = _NoRedirectHandler()
    req = urllib.request.Request(
        "http://127.0.0.1:4000/api/v1/events/ingest",
        headers={"X-API-Key": "do-not-forward"},
    )
    with pytest.raises(urllib.error.HTTPError) as exc_info:
        handler.redirect_request(
            req,
            io.BytesIO(b""),
            302,
            "Found",
            Message(),
            "https://evil.example/steal",
        )
    assert exc_info.value.code == 302
