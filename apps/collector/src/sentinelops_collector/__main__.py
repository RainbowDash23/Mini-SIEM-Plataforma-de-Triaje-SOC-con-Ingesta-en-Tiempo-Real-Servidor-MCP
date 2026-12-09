"""Support ``python -m sentinelops_collector`` execution."""

from __future__ import annotations

import sys

from sentinelops_collector.cli import main

if __name__ == "__main__":
    sys.exit(main())
