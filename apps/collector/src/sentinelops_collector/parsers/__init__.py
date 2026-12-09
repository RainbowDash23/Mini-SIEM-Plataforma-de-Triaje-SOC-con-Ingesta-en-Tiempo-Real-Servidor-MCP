"""Log parsers for SentinelOps collector."""

from __future__ import annotations

from collections.abc import Callable

from sentinelops_collector.models import NormalizedEvent
from sentinelops_collector.parsers.auth_log import parse_auth_line
from sentinelops_collector.parsers.jsonl import parse_jsonl_line
from sentinelops_collector.parsers.nginx_access import parse_nginx_line

LineParser = Callable[[str], NormalizedEvent | None]

PARSERS: dict[str, LineParser] = {
    "auth": parse_auth_line,
    "nginx": parse_nginx_line,
    "jsonl": parse_jsonl_line,
}


def get_parser(fmt: str) -> LineParser:
    """Return the line parser for a supported format ('auth', 'nginx', 'jsonl')."""
    parser = PARSERS.get(fmt)
    if parser is None:
        supported = ", ".join(sorted(PARSERS))
        raise ValueError(f"Unsupported collector format {fmt!r}. Supported: {supported}")
    return parser


__all__ = [
    "PARSERS",
    "LineParser",
    "get_parser",
    "parse_auth_line",
    "parse_jsonl_line",
    "parse_nginx_line",
]
