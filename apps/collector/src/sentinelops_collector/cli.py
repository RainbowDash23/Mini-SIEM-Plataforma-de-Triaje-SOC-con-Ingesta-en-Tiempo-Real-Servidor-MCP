"""Command-line entrypoint for the SentinelOps stdlib log collector."""

from __future__ import annotations

import argparse
import contextlib
import json
import logging
import signal
import sys
import threading
from collections.abc import Iterable, Sequence
from pathlib import Path
from typing import TextIO

from sentinelops_collector import __version__
from sentinelops_collector.models import MAX_BATCH_SIZE, NormalizedEvent
from sentinelops_collector.parsers import PARSERS, get_parser
from sentinelops_collector.shipper import (
    DEFAULT_API_KEY_ENV,
    DEFAULT_BATCH_SIZE,
    DEFAULT_MAX_RETRIES,
    DEFAULT_TIMEOUT_SECONDS,
    BatchShipper,
    CollectorError,
    ConfigurationError,
    load_api_key_from_env,
    validate_batch_size,
    validate_ingest_url,
)
from sentinelops_collector.tailer import follow_file_lines, read_lines_once

logger = logging.getLogger("sentinelops_collector")

DEFAULT_INGEST_URL = "http://127.0.0.1:4000/api/v1/events/ingest"


def build_arg_parser() -> argparse.ArgumentParser:
    """Build CLI argument parser. Accepts API key only via env var name (--api-key-env)."""
    parser = argparse.ArgumentParser(
        prog="sentinelops-collector",
        description="Zero-dependency log collector and normalizer for SentinelOps Mini-SIEM.",
    )
    parser.add_argument(
        "--format",
        dest="log_format",
        required=True,
        choices=sorted(PARSERS.keys()),
        help="Input log format: auth (Linux auth.log), nginx (Combined Log), or jsonl.",
    )
    parser.add_argument(
        "--input",
        dest="input_path",
        required=True,
        type=Path,
        help="Path to the log file to read or follow.",
    )
    parser.add_argument(
        "--url",
        default=DEFAULT_INGEST_URL,
        help=f"SentinelOps ingest endpoint URL (default: {DEFAULT_INGEST_URL}).",
    )

    mode_group = parser.add_mutually_exclusive_group()
    mode_group.add_argument(
        "--once",
        action="store_true",
        help="Read the entire input file once and exit (default mode).",
    )
    mode_group.add_argument(
        "--follow",
        action="store_true",
        help="Continuously follow the input file with rotation/truncation detection.",
    )

    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Parse and validate events locally without sending HTTP requests.",
    )
    parser.add_argument(
        "--batch-size",
        type=int,
        default=DEFAULT_BATCH_SIZE,
        help=(
            f"Events per HTTP ingest batch (1..{MAX_BATCH_SIZE}, default: {DEFAULT_BATCH_SIZE})."
        ),
    )
    parser.add_argument(
        "--timeout",
        type=float,
        default=DEFAULT_TIMEOUT_SECONDS,
        help=f"HTTP request timeout in seconds (default: {DEFAULT_TIMEOUT_SECONDS}).",
    )
    parser.add_argument(
        "--max-retries",
        type=int,
        default=DEFAULT_MAX_RETRIES,
        help=f"Maximum retries for 429/5xx/network errors (default: {DEFAULT_MAX_RETRIES}).",
    )
    parser.add_argument(
        "--api-key-env",
        default=DEFAULT_API_KEY_ENV,
        help=f"Environment variable holding the ingest API key (default: {DEFAULT_API_KEY_ENV}).",
    )
    parser.add_argument(
        "--sensor-id",
        default=None,
        help="Optional sensor identifier attached inside event metadata.sensorId.",
    )
    parser.add_argument(
        "--poll-interval",
        type=float,
        default=0.25,
        help="Polling interval in seconds for --follow mode (default: 0.25).",
    )
    parser.add_argument(
        "--verbose",
        action="store_true",
        help="Enable debug logging to stderr.",
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"%(prog)s {__version__}",
    )
    return parser


def _parse_stream(
    lines: Iterable[str],
    *,
    log_format: str,
    sensor_id: str | None,
    stats: dict[str, int],
) -> Iterable[NormalizedEvent]:
    line_parser = get_parser(log_format)
    for line in lines:
        stats["lines_read"] += 1
        event = line_parser(line)
        if event is None:
            stats["lines_skipped"] += 1
            continue
        enriched = event.with_sensor_metadata(sensor_id, log_format)
        # Validate contract before yielding so bad events never poison a batch
        try:
            enriched.to_api_dict()
        except ValueError as exc:
            logger.warning("Skipping event failing API contract validation: %s", exc)
            stats["lines_skipped"] += 1
            continue
        stats["events_parsed"] += 1
        yield enriched


def _install_signal_handlers(stop_event: threading.Event) -> list[tuple[int, object]]:
    previous: list[tuple[int, object]] = []

    def _handle_signal(signum: int, _frame: object) -> None:
        logger.info("Received signal %d; flushing remaining events and shutting down", signum)
        stop_event.set()

    for sig_name in ("SIGINT", "SIGTERM"):
        sig = getattr(signal, sig_name, None)
        if sig is None:
            continue
        try:
            prev = signal.getsignal(sig)
            signal.signal(sig, _handle_signal)
            previous.append((sig, prev))
        except (ValueError, OSError):
            # Signal registration fails if not in main thread
            pass
    return previous


def _restore_signal_handlers(previous: list[tuple[int, object]]) -> None:
    for sig, handler in previous:
        with contextlib.suppress(ValueError, OSError):
            signal.signal(sig, handler)  # type: ignore[arg-type]


def run_collector(
    argv: Sequence[str] | None = None,
    *,
    stdout: TextIO | None = None,
    stderr: TextIO | None = None,
    shipper_override: BatchShipper | None = None,
    stop_event: threading.Event | None = None,
) -> int:
    """Execute the collector CLI and return a POSIX exit code."""
    out = stdout if stdout is not None else sys.stdout
    err = stderr if stderr is not None else sys.stderr

    parser = build_arg_parser()
    try:
        args = parser.parse_args(argv)
    except SystemExit as exc:
        return int(exc.code) if isinstance(exc.code, int) else 2

    logging.basicConfig(
        level=logging.DEBUG if args.verbose else logging.INFO,
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
        stream=err,
        force=False,
    )

    try:
        validate_batch_size(args.batch_size)
        if not args.dry_run:
            validate_ingest_url(args.url)
        elif args.url != DEFAULT_INGEST_URL:
            # Validate explicitly provided URL even in --dry-run to catch mistakes early
            validate_ingest_url(args.url)

        if args.timeout <= 0:
            raise ConfigurationError("--timeout must be > 0")
        if args.max_retries < 0 or args.max_retries > 20:
            raise ConfigurationError("--max-retries must be between 0 and 20")
        if args.poll_interval <= 0:
            raise ConfigurationError("--poll-interval must be > 0")

        input_path: Path = args.input_path
        if not args.follow and not input_path.is_file():
            raise ConfigurationError(f"Input file does not exist: {input_path}")

        shipper: BatchShipper | None = None
        if not args.dry_run:
            if shipper_override is not None:
                shipper = shipper_override
            else:
                api_key = load_api_key_from_env(args.api_key_env)
                shipper = BatchShipper(
                    url=args.url,
                    api_key=api_key,
                    batch_size=args.batch_size,
                    timeout=args.timeout,
                    max_retries=args.max_retries,
                )
    except CollectorError as exc:
        print(f"error: {exc}", file=err)
        return 2

    effective_stop = stop_event if stop_event is not None else threading.Event()
    prev_handlers = _install_signal_handlers(effective_stop)

    stats = {"lines_read": 0, "lines_skipped": 0, "events_parsed": 0}
    try:
        if args.follow:
            lines: Iterable[str] = follow_file_lines(
                args.input_path,
                stop_event=effective_stop,
                poll_interval=args.poll_interval,
            )
        else:
            lines = read_lines_once(args.input_path)

        events = _parse_stream(
            lines,
            log_format=args.log_format,
            sensor_id=args.sensor_id,
            stats=stats,
        )

        if args.dry_run:
            serialized = [event.to_api_dict() for event in events]
            summary = {
                "mode": "dry-run",
                "format": args.log_format,
                "input": str(args.input_path),
                "linesRead": stats["lines_read"],
                "linesSkipped": stats["lines_skipped"],
                "eventsParsed": stats["events_parsed"],
                "events": serialized,
            }
            print(json.dumps(summary, indent=2, ensure_ascii=False), file=out)
            return 0

        if shipper is None:
            raise ConfigurationError("Batch shipper is not initialized")
        ship_summary = shipper.ship_batches(events)
        report = {
            "mode": "follow" if args.follow else "once",
            "format": args.log_format,
            "input": str(args.input_path),
            "url": shipper.url,
            "linesRead": stats["lines_read"],
            "linesSkipped": stats["lines_skipped"],
            "eventsParsed": stats["events_parsed"],
            "batchesSent": ship_summary.batches_sent,
            "eventsSent": ship_summary.events_sent,
            "ingestedCount": ship_summary.ingested_count,
            "alertsCreated": ship_summary.alerts_created,
            "alertsUpdated": ship_summary.alerts_updated,
        }
        print(json.dumps(report, indent=2, ensure_ascii=False), file=out)
        return 0
    except CollectorError as exc:
        print(f"error: {exc}", file=err)
        return 1
    finally:
        _restore_signal_handlers(prev_handlers)


def main(argv: Sequence[str] | None = None) -> int:
    """Console script entrypoint."""
    return run_collector(argv)
