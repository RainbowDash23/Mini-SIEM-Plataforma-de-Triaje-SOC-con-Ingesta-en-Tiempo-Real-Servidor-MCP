"""Tests for bounded --once reader and --follow tailer with truncation & rotation."""

from __future__ import annotations

import os
import threading
import time
from pathlib import Path

from sentinelops_collector.tailer import follow_file_lines, read_lines_once


def test_read_lines_once_skips_oversized_and_preserves_neighbors(tmp_path: Path) -> None:
    log_file = tmp_path / "sample.log"
    oversized = "X" * 20_000
    log_file.write_text(f"first-line\n{oversized}\nthird-line", encoding="utf-8")

    lines = list(read_lines_once(log_file, max_line_bytes=16_384))
    assert lines == ["first-line", "third-line"]


def test_follow_file_lines_handles_appends_and_truncation(tmp_path: Path) -> None:
    log_file = tmp_path / "live.log"
    log_file.write_text("line-1\n", encoding="utf-8")

    stop_event = threading.Event()
    collected: list[str] = []

    def worker() -> None:
        for line in follow_file_lines(log_file, stop_event=stop_event, poll_interval=0.02):
            collected.append(line)

    thread = threading.Thread(target=worker, daemon=True)
    thread.start()

    try:
        deadline = time.monotonic() + 2.0
        while len(collected) < 1 and time.monotonic() < deadline:
            time.sleep(0.02)
        assert collected == ["line-1"]

        # Append a new line
        with log_file.open("a", encoding="utf-8") as fh:
            fh.write("line-2\n")
            fh.flush()

        deadline = time.monotonic() + 2.0
        while len(collected) < 2 and time.monotonic() < deadline:
            time.sleep(0.02)
        assert collected == ["line-1", "line-2"]

        # Simulate copytruncate log rotation (file shrinks below current offset)
        with log_file.open("wb") as fh:
            fh.write(b"a\n")
            fh.flush()

        deadline = time.monotonic() + 2.0
        while len(collected) < 3 and time.monotonic() < deadline:
            time.sleep(0.02)
        assert collected == ["line-1", "line-2", "a"]
    finally:
        stop_event.set()
        thread.join(timeout=2.0)
        assert not thread.is_alive()


def test_follow_file_lines_handles_rotation_by_identity_change(
    tmp_path: Path, monkeypatch: object
) -> None:
    """Verify rotation detection when os.stat reports a new (st_dev, st_ino) identity."""
    log_file = tmp_path / "rotated.log"
    log_file.write_text("before-rotation\n", encoding="utf-8")

    stop_event = threading.Event()
    collected: list[str] = []
    real_stat = os.stat
    real_fstat = os.fstat
    state = {"generation": 0}
    fd_generations: dict[int, int] = {}

    class FakeStat:
        def __init__(self, wrapped: os.stat_result, generation: int) -> None:
            self.st_dev = wrapped.st_dev
            self.st_ino = wrapped.st_ino + (generation * 100_000)
            self.st_size = wrapped.st_size

    def patched_fstat(fd: int) -> object:
        res = real_fstat(fd)
        gen = fd_generations.setdefault(fd, state["generation"])
        return FakeStat(res, gen)

    def patched_stat(path: os.PathLike[str] | str, *args: object, **kwargs: object) -> object:
        res = real_stat(path, *args, **kwargs)  # type: ignore[arg-type]
        if Path(path) == log_file:
            return FakeStat(res, state["generation"])
        return res

    monkeypatch.setattr(os, "stat", patched_stat)  # type: ignore[attr-defined]
    monkeypatch.setattr(os, "fstat", patched_fstat)  # type: ignore[attr-defined]

    def worker() -> None:
        for line in follow_file_lines(log_file, stop_event=stop_event, poll_interval=0.02):
            collected.append(line)

    thread = threading.Thread(target=worker, daemon=True)
    thread.start()

    try:
        deadline = time.monotonic() + 2.0
        while len(collected) < 1 and time.monotonic() < deadline:
            time.sleep(0.02)
        assert collected == ["before-rotation"]

        # Flip generation first, then replace file content atomically (new inode simulation)
        state["generation"] = 1
        fd_generations.clear()
        log_file.write_text("after-rotation\n", encoding="utf-8")

        deadline = time.monotonic() + 2.0
        while len(collected) < 2 and time.monotonic() < deadline:
            time.sleep(0.02)
        assert collected == ["before-rotation", "after-rotation"]
    finally:
        stop_event.set()
        thread.join(timeout=2.0)
        assert not thread.is_alive()


def test_follow_file_lines_drains_all_pending_lines_on_file_not_found_rotation(
    tmp_path: Path, monkeypatch: object
) -> None:
    """Drain all pending lines (including partial) on FileNotFoundError rotation."""
    log_file = tmp_path / "missing-during-rotation.log"
    log_file.write_bytes(b"initial-line\n")

    stop_event = threading.Event()
    real_stat = os.stat
    state = {"phase": "initial"}

    def patched_stat(path: os.PathLike[str] | str, *args: object, **kwargs: object) -> object:
        if Path(path) == log_file and state["phase"] == "initial":
            state["phase"] = "draining"
            with log_file.open("ab") as fh:
                fh.write(b"pending-1\npending-2\npending-partial")
                fh.flush()
            raise FileNotFoundError(2, "No such file or directory", str(path))
        return real_stat(path, *args, **kwargs)  # type: ignore[arg-type]

    def on_sleep(_seconds: float) -> None:
        if state["phase"] == "draining":
            state["phase"] = "reopened"
            log_file.write_bytes(b"new-file-line-1\n")

    monkeypatch.setattr(os, "stat", patched_stat)  # type: ignore[attr-defined]

    gen = follow_file_lines(
        log_file,
        stop_event=stop_event,
        poll_interval=0.01,
        sleep_fn=on_sleep,
    )
    collected: list[str] = []
    try:
        for _ in range(5):
            collected.append(next(gen))
        assert collected == [
            "initial-line",
            "pending-1",
            "pending-2",
            "pending-partial",
            "new-file-line-1",
        ]
    finally:
        stop_event.set()
        gen.close()
