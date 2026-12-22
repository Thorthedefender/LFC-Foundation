"""Strict UTC millisecond timestamp profile (no local times or leap seconds)."""
from datetime import datetime, timezone
import re

from .errors import ValueContractError

_PATTERN = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{3}Z")


def parse_timestamp(value: object) -> datetime:
    if type(value) is not str or len(value) != 24 or _PATTERN.fullmatch(value) is None:
        raise ValueContractError("INVALID_TIMESTAMP", "Expected UTC timestamp with three fractional digits.")
    try:
        parsed = datetime.strptime(value, "%Y-%m-%dT%H:%M:%S.%fZ").replace(tzinfo=timezone.utc)
    except ValueError as exc:
        raise ValueContractError("INVALID_TIMESTAMP", "Invalid calendar date or time.") from exc
    if format_timestamp(parsed) != value:
        raise ValueContractError("INVALID_TIMESTAMP", "Expected canonical timestamp.")
    return parsed


def format_timestamp(value: object) -> str:
    if not isinstance(value, datetime) or value.tzinfo is None or value.utcoffset() is None:
        raise ValueContractError("INVALID_TIMESTAMP", "Timezone-aware datetime required.")
    try:
        value = value.astimezone(timezone.utc)
    except (OverflowError, ValueError) as exc:
        raise ValueContractError("INVALID_TIMESTAMP", "Timestamp outside UTC calendar range.") from exc
    if value.microsecond % 1000:
        raise ValueContractError("INVALID_TIMESTAMP", "Millisecond precision required; no implicit truncation.")
    return (f"{value.year:04d}-{value.month:02d}-{value.day:02d}T"
            f"{value.hour:02d}:{value.minute:02d}:{value.second:02d}.{value.microsecond // 1000:03d}Z")
