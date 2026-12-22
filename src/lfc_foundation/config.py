"""Strict local-only scaffold configuration; no external credentials."""
from __future__ import annotations

from dataclasses import dataclass
import json
from pathlib import Path
from typing import Any

MAX_CONFIG_BYTES = 16 * 1024
_LEVELS = frozenset({"DEBUG", "INFO", "WARN", "ERROR"})
_KEYS = frozenset({"schema_version", "profile", "log_level"})


class ConfigError(ValueError):
    """A safe, user-facing configuration error."""


@dataclass(frozen=True)
class Config:
    schema_version: int = 1
    profile: str = "local"
    log_level: str = "INFO"


def _unique_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ConfigError("Duplicate configuration field.")
        result[key] = value
    return result


def _reject_constant(_value: str) -> None:
    raise ConfigError("Non-finite JSON numbers are not supported.")


def validate_config(data: Any) -> Config:
    if not isinstance(data, dict) or frozenset(data) != _KEYS:
        raise ConfigError("Expected exactly schema_version, profile and log_level.")
    if type(data["schema_version"]) is not int or data["schema_version"] != 1:
        raise ConfigError("Unsupported configuration schema_version.")
    if not isinstance(data["profile"], str) or data["profile"] not in {"local", "test"}:
        raise ConfigError("Only local and test profiles are available.")
    if not isinstance(data["log_level"], str) or data["log_level"] not in _LEVELS:
        raise ConfigError("Unsupported log_level.")
    return Config(**data)


def load_config(path: Path | None = None) -> Config:
    if path is None:
        return Config()
    try:
        with path.open("rb") as stream:
            raw = stream.read(MAX_CONFIG_BYTES + 1)
    except OSError as exc:
        raise ConfigError("Configuration file could not be read.") from exc
    if len(raw) > MAX_CONFIG_BYTES:
        raise ConfigError("Configuration file exceeds the size limit.")
    try:
        decoded = json.loads(
            raw.decode("utf-8"),
            object_pairs_hook=_unique_object,
            parse_constant=_reject_constant,
        )
    except (UnicodeError, json.JSONDecodeError, RecursionError) as exc:
        raise ConfigError("Configuration must be valid UTF-8 JSON.") from exc
    return validate_config(decoded)
