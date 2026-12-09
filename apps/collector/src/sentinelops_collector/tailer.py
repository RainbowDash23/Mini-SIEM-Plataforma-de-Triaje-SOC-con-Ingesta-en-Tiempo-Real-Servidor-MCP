"""Safe file reader/tailer supporting --once and --follow with rotation and truncation handling."""

from __future__ import annotations

import logging
import os
import threading
import time
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import BinaryIO

from sentinelops_collector.models import MAX_LINE_BYTES

logger = logging.getLogger(__name__)


def _drain_oversized_line(handle: BinaryIO, chunk_size: int = 4096) -> None:
    """Discard remaining bytes of an oversized line up to and including the next newline."""
    while True:
        chunk = handle.read(chunk_size)
        if not chunk:
            return
        nl_index = chunk.find(b"\n")
        if nl_index != -1:
            # Rewind so the next read starts right after the newline
            excess = len(chunk) - (nl_index + 1)
            if excess > 0:
                handle.seek(-excess, os.SEEK_CUR)
            return


def _read_bounded_line(
    handle: BinaryIO,
    *,
    max_line_bytes: int,
    allow_partial_eof: bool,
) -> tuple[str | None, bool, bool]:
    """Read one bounded line from a binary file handle.

    Returns ``(decoded_line, reached_eof, skipped_oversized)``.
    When ``allow_partial_eof`` is False and a partial line without trailing ``\\n`` is read,
    seeks back to the line start and reports ``(None, True, False)`` so follow mode waits for
    the writer to finish the line.
    """
    start_pos = handle.tell()
    raw = handle.readline(max_line_bytes + 1)
    if not raw:
        return None, True, False

    if len(raw) > max_line_bytes and not raw.endswith(b"\n"):
        _drain_oversized_line(handle)
        logger.warning("Discarded oversized line exceeding %d bytes", max_line_bytes)
        return None, False, True

    if not raw.endswith(b"\n") and not allow_partial_eof:
        handle.seek(start_pos)
        return None, True, False

    stripped = raw.rstrip(b"\r\n")
    if len(stripped) > max_line_bytes:
        logger.warning("Discarded oversized line exceeding %d bytes", max_line_bytes)
        return None, False, True

    return stripped.decode("utf-8", errors="replace"), False, False


def _file_identity(stat_result: os.stat_result) -> tuple[int, int]:
    return (stat_result.st_dev, stat_result.st_ino)


def read_lines_once(
    file_path: Path,
    *,
    max_line_bytes: int = MAX_LINE_BYTES,
) -> Iterator[str]:
    """Read all bounded lines from ``file_path`` once and exit."""
    with file_path.open("rb") as handle:
        while True:
            line, eof, skipped = _read_bounded_line(
                handle,
                max_line_bytes=max_line_bytes,
                allow_partial_eof=True,
            )
            if eof:
                break
            if skipped or line is None:
                continue
            yield line


def follow_file_lines(
    file_path: Path,
    *,
    stop_event: threading.Event | None = None,
    poll_interval: float = 0.25,
    max_line_bytes: int = MAX_LINE_BYTES,
    sleep_fn: Callable[[float], None] = time.sleep,
) -> Iterator[str]:
    """Continuously tail ``file_path``, handling truncation and rotation across POSIX/Windows."""
    if poll_interval <= 0:
        raise ValueError("poll_interval must be > 0")

    def should_stop() -> bool:
        return stop_event is not None and stop_event.is_set()

    handle: BinaryIO | None = None
    open_identity: tuple[int, int] | None = None

    try:
        while not should_stop():
            if handle is None:
                try:
                    handle = file_path.open("rb")
                    open_identity = _file_identity(os.fstat(handle.fileno()))
                except FileNotFoundError:
                    sleep_fn(poll_interval)
                    continue

            line, eof, skipped = _read_bounded_line(
                handle,
                max_line_bytes=max_line_bytes,
                allow_partial_eof=False,
            )
            if skipped:
                continue
            if line is not None:
                yield line
                continue

            if eof:
                current_pos = handle.tell()
                try:
                    path_stat = os.stat(file_path)
                except FileNotFoundError:
                    # File was moved/removed during rotation; drain any remaining line and reopen
                    tail_line, _, tail_skipped = _read_bounded_line(
                        handle,
                        max_line_bytes=max_line_bytes,
                        allow_partial_eof=True,
                    )
                    if not tail_skipped and tail_line is not None:
                        yield tail_line
                    handle.close()
                    handle = None
                    open_identity = None
                    sleep_fn(poll_interval)
                    continue

                path_identity = _file_identity(path_stat)
                rotated = open_identity is not None and path_identity != open_identity
                truncated = path_stat.st_size < current_pos

                if rotated:
                    # Drain any remaining bytes from the rotated file descriptor before switching
                    while True:
                        rem_line, rem_eof, rem_skipped = _read_bounded_line(
                            handle,
                            max_line_bytes=max_line_bytes,
                            allow_partial_eof=True,
                        )
                        if rem_eof:
                            break
                        if not rem_skipped and rem_line is not None:
                            yield rem_line
                    handle.close()
                    handle = None
                    open_identity = None
                    logger.info("Detected log rotation on %s; reopening", file_path)
                    continue

                if truncated:
                    logger.info("Detected log truncation on %s; rewinding to offset 0", file_path)
                    handle.seek(0)
                    continue

                sleep_fn(poll_interval)
    finally:
        if handle is not None:
            handle.close()
