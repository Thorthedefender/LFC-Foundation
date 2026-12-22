"""LFC canonical JSON subset, not a generic inbound JSON/API parser."""
from __future__ import annotations

import json
from typing import Any
from .errors import ValueContractError
from .money import MAX_MINOR

MAX_BYTES = 256 * 1024
MAX_STRING_BYTES = 16 * 1024
MAX_KEY_BYTES = 256
MAX_DEPTH = 32
MAX_NODES = 10000


def _fail() -> ValueContractError:
    return ValueContractError("INVALID_CANONICAL_JSON", "Invalid canonical JSON value or bound.")


def _utf8(value: str, maximum: int) -> None:
    try:
        valid = len(value.encode("utf-8")) <= maximum
    except UnicodeError as exc:
        raise _fail() from exc
    if not valid:
        raise _fail()


def _charge(nodes: list[int], amount: int) -> None:
    nodes[1] += amount
    if nodes[1] > MAX_BYTES:
        raise _fail()


def _validate(value: Any, depth: int, nodes: list[int]) -> None:
    nodes[0] += 1
    if depth > MAX_DEPTH or nodes[0] > MAX_NODES:
        raise _fail()
    kind = type(value)
    if value is None or kind is bool:
        _charge(nodes, len(json.dumps(value)))
        return
    if kind is int:
        if abs(value) > MAX_MINOR:
            raise _fail()
        _charge(nodes, len(str(value)))
        return
    if kind is str:
        _utf8(value, MAX_STRING_BYTES)
        _charge(nodes, len(json.dumps(value, ensure_ascii=False).encode('utf-8')))
        return
    if kind is list:
        _charge(nodes, 2 + max(0, len(value) - 1))
        for item in value:
            _validate(item, depth + 1, nodes)
        return
    if kind is dict:
        _charge(nodes, 2 + max(0, len(value) - 1) + len(value))
        for key, item in value.items():
            if type(key) is not str:
                raise _fail()
            _utf8(key, MAX_KEY_BYTES)
            _charge(nodes, len(json.dumps(key, ensure_ascii=False).encode('utf-8')))
            _validate(item, depth + 1, nodes)
        return
    raise _fail()


def _unique(pairs: list[tuple[str, Any]]) -> dict:
    result = {}
    for key, value in pairs:
        if key in result:
            raise _fail()
        result[key] = value
    return result


def _noninteger(_value: str) -> None:
    raise _fail()


def encode_canonical(value: Any) -> bytes:
    _validate(value, 0, [0, 0])
    result = json.dumps(value, sort_keys=True, ensure_ascii=False, separators=(",", ":"), allow_nan=False).encode("utf-8")
    if len(result) > MAX_BYTES:
        raise _fail()
    return result


def decode_canonical(raw: bytes) -> Any:
    if type(raw) is not bytes or len(raw) > MAX_BYTES:
        raise _fail()
    try:
        data = json.loads(raw.decode("utf-8"), object_pairs_hook=_unique,
                          parse_float=_noninteger, parse_constant=_noninteger)
        canonical = encode_canonical(data)
    except (UnicodeError, ValueError, RecursionError) as exc:
        raise _fail() from exc
    if canonical != raw:
        raise _fail()
    return data
