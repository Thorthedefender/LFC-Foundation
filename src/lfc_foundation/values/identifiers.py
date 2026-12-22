"""Canonical LFC opaque UUIDv4 identifiers using the standard generator."""
import re
import uuid

from .errors import ValueContractError

_PATTERN = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}")


def parse_id(value: object) -> str:
    if type(value) is not str or len(value) != 36 or _PATTERN.fullmatch(value) is None:
        raise ValueContractError("INVALID_ID", "Expected lowercase canonical UUIDv4.")
    return value


def new_id() -> str:
    return parse_id(str(uuid.uuid4()))
