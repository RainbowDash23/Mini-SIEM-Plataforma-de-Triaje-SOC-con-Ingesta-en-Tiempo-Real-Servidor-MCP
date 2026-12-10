"""Unit and security tests for auth_log, nginx_access, and jsonl parsers."""

from __future__ import annotations

import json
import time

import pytest

from sentinelops_collector.models import MAX_LINE_BYTES
from sentinelops_collector.parsers import parse_auth_line, parse_jsonl_line, parse_nginx_line


class TestAuthLogParser:
    def test_parses_sshd_failed_password_bsd_syslog(self) -> None:
        line = (
            "Dec  9 14:20:04 bastion-01 sshd[4821]: "
            "Failed password for root from 198.51.100.77 port 51204 ssh2"
        )
        event = parse_auth_line(line, reference_year=2026)
        assert event is not None
        assert event.source == "ssh"
        assert event.event_type == "ssh_auth_failed"
        assert event.source_ip == "198.51.100.77"
        assert event.source_port == 51204
        assert event.target_port == 22
        assert event.username == "root"
        assert event.occurred_at == "2026-12-09T14:20:04Z"
        assert event.action == "deny"

    def test_parses_sshd_invalid_user_and_accepted_iso_syslog(self) -> None:
        invalid_line = (
            "2026-12-09T14:20:10Z bastion-01 sshd[4823]: "
            "Invalid user oracle from 198.51.100.77 port 51215"
        )
        ev_invalid = parse_auth_line(invalid_line)
        assert ev_invalid is not None
        assert ev_invalid.source == "ssh"
        assert ev_invalid.event_type == "ssh_auth_failed"
        assert ev_invalid.username == "oracle"
        assert ev_invalid.occurred_at == "2026-12-09T14:20:10Z"

        accepted_line = (
            "2026-12-09T14:20:01Z bastion-01 sshd[4810]: "
            "Accepted publickey for deploy from 10.20.0.50 port 54012 ssh2"
        )
        ev_ok = parse_auth_line(accepted_line)
        assert ev_ok is not None
        assert ev_ok.source == "ssh"
        assert ev_ok.event_type == "ssh_auth_success"
        assert ev_ok.username == "deploy"
        assert ev_ok.action == "allow"

    def test_parses_sudo_shadow_access_and_privilege_escalation(self) -> None:
        shadow_line = (
            "Dec  9 14:20:25 bastion-01 sudo: svc-backup : "
            "TTY=pts/0 ; PWD=/root ; USER=root ; COMMAND=/usr/bin/cat /etc/shadow"
        )
        ev_shadow = parse_auth_line(shadow_line, reference_year=2026)
        assert ev_shadow is not None
        assert ev_shadow.source == "auth"
        assert ev_shadow.event_type == "shadow_file_access"
        assert ev_shadow.username == "svc-backup"
        assert ev_shadow.severity_hint == "critical"
        assert ev_shadow.source_ip == "127.0.0.1"

        esc_line = (
            "Dec  9 14:20:32 bastion-01 sudo: secops-admin : "
            "TTY=pts/1 ; PWD=/tmp ; USER=root ; RHOST=203.0.113.99 ; COMMAND=/bin/bash -i"
        )
        ev_esc = parse_auth_line(esc_line, reference_year=2026)
        assert ev_esc is not None
        assert ev_esc.source == "auth"
        assert ev_esc.event_type == "sudo_escalation_anomaly"
        assert ev_esc.username == "secops-admin"
        assert ev_esc.source_ip == "203.0.113.99"

    def test_parses_su_privileged_session(self) -> None:
        su_line = (
            "Dec  9 14:21:00 bastion-01 su[912]: "
            "pam_unix(su:session): session opened for user root(uid=0) by admin(uid=1000)"
        )
        ev = parse_auth_line(su_line, reference_year=2026)
        assert ev is not None
        assert ev.source == "auth"
        assert ev.event_type == "sudo_escalation_anomaly"
        assert ev.username == "root"

    def test_sanitizes_control_chars_and_rejects_malformed_or_oversized(self) -> None:
        dirty = (
            "Dec  9 14:20:04 bastion-01 sshd[4821]: "
            "Failed password for \x00root\x1b[31m from 198.51.100.77 port 51204 ssh2\x07"
        )
        ev = parse_auth_line(dirty, reference_year=2026)
        assert ev is not None
        assert "\x00" not in ev.raw_payload
        assert "\x1b" not in ev.raw_payload
        assert "\x07" not in ev.raw_payload
        assert ev.username == "root"

        assert parse_auth_line("not a valid syslog line") is None
        assert parse_auth_line("") is None
        assert parse_auth_line("A" * (MAX_LINE_BYTES + 1)) is None

    def test_auth_parser_resists_redos(self) -> None:
        adversarial_lines = [
            "Dec  9 14:20:04 bastion-01 sshd[1]: Failed password for " + ("a" * 15_000),
            "2026-12-09T14:20:04Z " + (" " * 15_000) + "sshd[1]: Failed",
            "Dec  9 14:20:04 bastion-01 sudo: " + ("a ; " * 3_500),
        ]
        started = time.perf_counter()
        for line in adversarial_lines:
            parse_auth_line(line)
        elapsed = time.perf_counter() - started
        assert elapsed < 0.25


class TestNginxAccessParser:
    def test_parses_auth_failure_and_exploit_probes(self) -> None:
        auth_fail = (
            "203.0.113.52 - - [09/Dec/2026:14:21:02 +0000] "
            '"POST /api/v1/auth/login HTTP/1.1" 401 182 "-" "python-requests/2.32.3"'
        )
        ev_fail = parse_nginx_line(auth_fail)
        assert ev_fail is not None
        assert ev_fail.source == "http_nginx"
        assert ev_fail.event_type == "http_auth_failed"
        assert ev_fail.source_ip == "203.0.113.52"
        assert ev_fail.http_method == "POST"
        assert ev_fail.http_path == "/api/v1/auth/login"
        assert ev_fail.http_status == 401
        assert ev_fail.user_agent == "python-requests/2.32.3"
        assert ev_fail.occurred_at == "2026-12-09T14:21:02Z"

        sqli = (
            "192.0.2.84 - - [09/Dec/2026:14:21:25 +0000] "
            "\"GET /api/v1/items?id=1' OR 1=1 UNION SELECT username,password "
            'FROM users-- HTTP/1.1" 403 215 "-" "sqlmap/1.8.4"'
        )
        ev_sqli = parse_nginx_line(sqli)
        assert ev_sqli is not None
        assert ev_sqli.source == "http_nginx"
        assert ev_sqli.event_type == "http_waf_alert"
        assert ev_sqli.severity_hint == "critical"
        assert ev_sqli.http_method == "GET"
        assert "UNION SELECT" in (ev_sqli.http_path or "")
        assert "UNION SELECT" in ev_sqli.raw_payload

    def test_parses_ipv6_and_rejects_malformed_or_oversized(self) -> None:
        ipv6_line = (
            "2001:db8::42 - analyst [09/Dec/2026:14:21:30 +0000] "
            '"GET /health HTTP/1.1" 200 12 "-" "curl/8.7.1"'
        )
        ev = parse_nginx_line(ipv6_line)
        assert ev is not None
        assert ev.source_ip == "2001:db8::42"
        assert ev.username == "analyst"
        assert ev.event_type == "http_access"

        assert parse_nginx_line("malformed nginx line") is None
        bad_ip = '999.999.999.999 - - [09/Dec/2026:14:21:30 +0000] "GET / HTTP/1.1" 200 1'
        assert parse_nginx_line(bad_ip) is None
        assert parse_nginx_line("1" * (MAX_LINE_BYTES + 1)) is None

    def test_nginx_parser_resists_redos(self) -> None:
        adversarial_lines = [
            '192.0.2.1 - - [09/Dec/2026:14:21:30 +0000] "' + ("A " * 7_500) + '" 200 1',
            "192.0.2.1 " + ('"' * 15_000),
            "192.0.2.1 - - [" + ("[" * 15_000),
        ]
        started = time.perf_counter()
        for line in adversarial_lines:
            parse_nginx_line(line)
        elapsed = time.perf_counter() - started
        assert elapsed < 0.25


class TestJsonlParser:
    def test_normalizes_firewall_and_windows_records(self) -> None:
        fw_line = json.dumps(
            {
                "timestamp": "2026-12-09T14:22:01Z",
                "category": "firewall",
                "action": "drop",
                "src_ip": "198.51.100.214",
                "dst_ip": "10.20.1.50",
                "src_port": 55101,
                "dst_port": 22,
                "proto": "tcp",
                "severity": "medium",
                "message": "Perimeter FW drop",
            }
        )
        ev_fw = parse_jsonl_line(fw_line)
        assert ev_fw is not None
        assert ev_fw.source == "network_firewall"
        assert ev_fw.event_type == "firewall_drop"
        assert ev_fw.source_ip == "198.51.100.214"
        assert ev_fw.target_ip == "10.20.1.50"
        assert ev_fw.target_port == 22
        assert ev_fw.protocol == "TCP"
        assert ev_fw.metadata is not None
        assert ev_fw.metadata["message"] == "Perimeter FW drop"
        # Strict API contract check
        api_dict = ev_fw.to_api_dict()
        assert "message" not in api_dict
        assert "dst_port" not in api_dict

        win_line = json.dumps(
            {
                "TimeCreated": "2026-12-09T14:22:18Z",
                "EventID": 4672,
                "TargetUserName": "admin",
                "IpAddress": "10.20.0.42",
                "workstation": "DC-01",
            }
        )
        ev_win = parse_jsonl_line(win_line)
        assert ev_win is not None
        assert ev_win.source == "auth"
        assert ev_win.event_type == "sudo_escalation_anomaly"
        assert ev_win.username == "admin"
        assert ev_win.metadata is not None
        assert ev_win.metadata["windowsEventId"] == 4672

    @pytest.mark.parametrize(
        "bad_line",
        [
            "",
            "not json",
            "[1, 2, 3]",
            json.dumps({"source": "network_firewall", "eventType": "firewall_drop"}),
            json.dumps({"sourceIp": "not-an-ip", "source": "ssh", "eventType": "ssh_auth_failed"}),
            "{" + ('"a":1,' * 3_500) + '"z":1}',
        ],
    )
    def test_rejects_malformed_or_oversized_jsonl(self, bad_line: str) -> None:
        assert parse_jsonl_line(bad_line) is None

    def test_jsonl_sanitizes_control_characters(self) -> None:
        dirty_json = json.dumps(
            {
                "source": "network_firewall",
                "eventType": "firewall_drop",
                "sourceIp": "198.51.100.1",
                "targetPort": 443,
                "rawPayload": "DROP\x00\x1b[31m port 443\x07",
            }
        )
        ev = parse_jsonl_line(dirty_json)
        assert ev is not None
        assert "\x00" not in ev.raw_payload
        assert "\x1b" not in ev.raw_payload
        assert "\x07" not in ev.raw_payload

    def test_jsonl_parses_valid_10kb_to_14kb_record_before_truncating_raw_payload(self) -> None:
        from sentinelops_collector.models import MAX_RAW_PAYLOAD_CHARS

        long_blob = "X" * 11_500
        line_without_raw_field = json.dumps(
            {
                "timestamp": "2026-12-10T12:00:00Z",
                "source": "network_firewall",
                "eventType": "firewall_drop",
                "sourceIp": "198.51.100.214",
                "targetIp": "10.20.1.50",
                "targetPort": 8443,
                "protocol": "tcp",
                "severity": "medium",
                "longContext": long_blob,
            }
        )
        assert MAX_RAW_PAYLOAD_CHARS < len(line_without_raw_field.encode("utf-8")) < MAX_LINE_BYTES

        ev_fallback = parse_jsonl_line(line_without_raw_field)
        assert ev_fallback is not None
        assert ev_fallback.source == "network_firewall"
        assert ev_fallback.target_port == 8443
        assert len(ev_fallback.raw_payload) == MAX_RAW_PAYLOAD_CHARS
        assert ev_fallback.to_api_dict()["targetPort"] == 8443

        line_with_raw_field = json.dumps(
            {
                "timestamp": "2026-12-10T12:00:05Z",
                "source": "http_nginx",
                "eventType": "http_waf_alert",
                "sourceIp": "192.0.2.84",
                "httpMethod": "POST",
                "httpPath": "/api/v1/upload",
                "httpStatus": 403,
                "rawPayload": "REQ=" + ("A" * 12_000),
            }
        )
        assert MAX_RAW_PAYLOAD_CHARS < len(line_with_raw_field.encode("utf-8")) < MAX_LINE_BYTES

        ev_explicit = parse_jsonl_line(line_with_raw_field)
        assert ev_explicit is not None
        assert ev_explicit.http_status == 403
        assert len(ev_explicit.raw_payload) == MAX_RAW_PAYLOAD_CHARS
        assert ev_explicit.raw_payload.startswith("REQ=AAAA")
