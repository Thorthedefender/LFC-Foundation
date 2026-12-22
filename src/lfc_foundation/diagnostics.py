"""Local environment readiness report; no network or secret inspection."""
from __future__ import annotations

import sys
from collections.abc import Sequence
from .config import Config
from .version import COMPONENT, VERSION


def runtime_supported(version: Sequence[int]) -> bool:
    return len(version) >= 2 and (3, 12) <= tuple(version[:2]) < (4, 0)


def report(config: Config) -> dict[str, object]:
    supported = runtime_supported(sys.version_info)
    return {
        "component": COMPONENT,
        "version": VERSION,
        "profile": config.profile,
        "config_schema": config.schema_version,
        "python": ".".join(str(part) for part in sys.version_info[:3]),
        "ready": supported,
        "network_enabled": False,
        "product_release": False,
    }
