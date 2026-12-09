"""CLI tests, API contract conformance tests, and local HTTP round-trip tests."""

from __future__ import annotations

import http.server
import io
import json
import threading
from pathlib import Path
from typing import Any

import pytest

from sentinelops_collector.cli import run_collector
from sentinelops_collector.models import ALLOWED_EVENT_KEYS, validate_event_contract

SAMPLES_DIR = Path(__file__).resolve().parent.parent / "samples"


@pytest.mark.parametrize(
    ("fmt", "filename", "expected_min_events"),
    [
        ("auth", "auth.log", 9),
        ("nginx", "nginx-access.log", 11),
        ("jsonl", "events.jsonl", 8),
    ],
)
def test_cli_dry_run_validates_strict_api_contract_for_all_samples(
    fmt: str, filename: str, expected_min_events: int
) -> None:
    stdout = io.StringIO()
    stderr = io.StringIO()
    sample_path = SAMPLES_DIR / filename

    exit_code = run_collector(
        [
            "--format",
            fmt,
            "--input",
            str(sample_path),
            "--once",
            "--dry-run",
            "--sensor-id",
            "sensor-lab-01",
        ],
        stdout=stdout,
        stderr=stderr,
    )

    assert exit_code == 0, stderr.getvalue()
    report = json.loads(stdout.getvalue())
    assert report["mode"] == "dry-run"
    assert report["eventsParsed"] >= expected_min_events

    for event in report["events"]:
        assert set(event.keys()).issubset(ALLOWED_EVENT_KEYS)
        validate_event_contract(event)
        assert event["metadata"]["sensorId"] == "sensor-lab-01"
        assert event["metadata"]["collectorFormat"] == fmt


def test_samples_satisfy_all_five_mitre_sigma_rule_conditions() -> None:
    """Contract check: verify the 3 sample files emit events matching all 5 Sigma rules."""
    events_by_fmt: dict[str, list[dict[str, Any]]] = {}
    for fmt, filename in (
        ("auth", "auth.log"),
        ("nginx", "nginx-access.log"),
        ("jsonl", "events.jsonl"),
    ):
        stdout = io.StringIO()
        code = run_collector(
            ["--format", fmt, "--input", str(SAMPLES_DIR / filename), "--once", "--dry-run"],
            stdout=stdout,
            stderr=io.StringIO(),
        )
        assert code == 0
        events_by_fmt[fmt] = json.loads(stdout.getvalue())["events"]

    # T1110: >= 5 ssh_auth_failed from same sourceIp
    ssh_fails = [
        e
        for e in events_by_fmt["auth"]
        if e["source"] == "ssh" and e["eventType"] == "ssh_auth_failed"
    ]
    assert len(ssh_fails) >= 5
    assert len({e["sourceIp"] for e in ssh_fails}) == 1

    # T1078: >= 1 privileged account anomaly
    priv_types = {
        "sudo_escalation_anomaly",
        "unusual_geo_login",
        "shadow_file_access",
        "iam_policy_tamper",
    }
    priv = [
        e
        for e in events_by_fmt["auth"]
        if e["source"] == "auth"
        and e.get("username") in {"root", "admin", "svc-backup", "secops-admin"}
        and e["eventType"] in priv_types
    ]
    assert len(priv) >= 1

    # T1110.003: >= 6 HTTP 401/403 from same sourceIp
    auth_spike = [
        e
        for e in events_by_fmt["nginx"]
        if e["source"] == "http_nginx"
        and e.get("httpStatus") in {401, 403}
        and e["sourceIp"] == "203.0.113.52"
    ]
    assert len(auth_spike) >= 6

    # T1190: >= 1 SQLi or XSS pattern in rawPayload
    probes = [
        e
        for e in events_by_fmt["nginx"]
        if e["source"] == "http_nginx"
        and any(p in e["rawPayload"].lower() for p in ("union select", "' or 1=1", "<script"))
    ]
    assert len(probes) >= 1

    # T1046: >= 6 distinct targetPort drops/probes from same sourceIp
    scan_ports = {
        e["targetPort"]
        for e in events_by_fmt["jsonl"]
        if e["source"] == "network_firewall"
        and e["eventType"] in {"firewall_drop", "firewall_syn_probe"}
        and e["sourceIp"] == "198.51.100.214"
    }
    assert len(scan_ports) >= 6


def test_cli_rejects_invalid_url_batch_size_and_raw_api_key_flag(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    sample = str(SAMPLES_DIR / "auth.log")

    # Reject file:// URL
    err = io.StringIO()
    assert (
        run_collector(
            ["--format", "auth", "--input", sample, "--url", "file:///etc/passwd", "--dry-run"],
            stdout=io.StringIO(),
            stderr=err,
        )
        == 2
    )

    # Reject invalid batch-size (> 200 or < 1)
    assert (
        run_collector(
            ["--format", "auth", "--input", sample, "--batch-size", "201", "--dry-run"],
            stdout=io.StringIO(),
            stderr=io.StringIO(),
        )
        == 2
    )
    assert (
        run_collector(
            ["--format", "auth", "--input", sample, "--batch-size", "0", "--dry-run"],
            stdout=io.StringIO(),
            stderr=io.StringIO(),
        )
        == 2
    )

    # Reject raw --api-key CLI flag (secrets must only come from environment variable)
    assert (
        run_collector(
            ["--format", "auth", "--input", sample, "--api-key", "leaked"],
            stdout=io.StringIO(),
            stderr=io.StringIO(),
        )
        == 2
    )

    # Reject missing env var when not --dry-run
    monkeypatch.delenv("SENTINELOPS_MISSING_TEST_KEY", raising=False)
    err_missing = io.StringIO()
    assert (
        run_collector(
            [
                "--format",
                "auth",
                "--input",
                sample,
                "--url",
                "http://127.0.0.1:4000/api/v1/events/ingest",
                "--api-key-env",
                "SENTINELOPS_MISSING_TEST_KEY",
            ],
            stdout=io.StringIO(),
            stderr=err_missing,
        )
        == 2
    )
    assert "SENTINELOPS_MISSING_TEST_KEY" in err_missing.getvalue()


def test_cli_live_http_roundtrip_with_local_server(monkeypatch: pytest.MonkeyPatch) -> None:
    received_batches: list[dict[str, Any]] = []
    received_keys: list[str | None] = []

    class _Handler(http.server.BaseHTTPRequestHandler):
        def do_POST(self) -> None:
            length = int(self.headers.get("Content-Length", "0"))
            raw = self.rfile.read(length)
            body = json.loads(raw.decode("utf-8"))
            received_batches.append(body)
            received_keys.append(self.headers.get("X-API-Key"))
            resp = json.dumps(
                {
                    "accepted": True,
                    "ingestedCount": len(body["events"]),
                    "alertsCreated": 1,
                    "alertsUpdated": 0,
                }
            ).encode("utf-8")
            self.send_response(202)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(resp)))
            self.end_headers()
            self.wfile.write(resp)

        def log_message(self, _format: str, *_args: object) -> None:
            return None

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()

    try:
        monkeypatch.setenv("TEST_INGEST_KEY", "local-roundtrip-secret")
        stdout = io.StringIO()
        stderr = io.StringIO()
        code = run_collector(
            [
                "--format",
                "jsonl",
                "--input",
                str(SAMPLES_DIR / "events.jsonl"),
                "--url",
                f"http://127.0.0.1:{port}/api/v1/events/ingest",
                "--once",
                "--batch-size",
                "3",
                "--api-key-env",
                "TEST_INGEST_KEY",
                "--sensor-id",
                "edge-fw-01",
            ],
            stdout=stdout,
            stderr=stderr,
        )
        assert code == 0, stderr.getvalue()
        report = json.loads(stdout.getvalue())
        assert report["eventsSent"] == 8
        assert report["batchesSent"] == 3
        assert len(received_batches) == 3
        assert all(k == "local-roundtrip-secret" for k in received_keys)
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2.0)
