"""Bounded UTF-8 JSON input without duplicate keys or non-finite values."""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any

MAX_BYTES = 256 * 1024


class RegistryInputError(ValueError):
    """Safe diagnostic, with no source JSON values or path."""


def _unique(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for k, v in pairs:
        if k in result:
            raise RegistryInputError("Duplicate registry field.")
        result[k] = v
    return result


def _constant(_value: str) -> None:
    raise RegistryInputError("Non-finite registry number.")


def read_registry(path: Path) -> Any:
    try:
        with path.open("rb") as f:
            raw = f.read(MAX_BYTES + 1)
    except OSError as exc:
        raise RegistryInputError("Registry file could not be read.") from exc
    if len(raw) > MAX_BYTES:
        raise RegistryInputError("Registry file exceeds the size limit.")
    try:
        return json.loads(raw.decode("utf-8"), object_pairs_hook=_unique, parse_constant=_constant)
    except (UnicodeError, ValueError, RecursionError) as exc:
        if isinstance(exc, RegistryInputError):
            raise
        raise RegistryInputError("Registry must be valid UTF-8 JSON.") from exc
