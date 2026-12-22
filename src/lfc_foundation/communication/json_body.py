"""Bounded ordinary JSON response parser; canonical values enforced, wire need not be canonical."""
import json
from ..values import encode_canonical, ValueContractError
from ..values.serialization import MAX_BYTES
from .errors import CommunicationError


def _unique(pairs):
    result={}
    for k,v in pairs:
        if k in result:
            raise ValueError("duplicate")
        result[k]=v
    return result


def _no_float(_):
    raise ValueError("non-integer")


def decode_body(raw):
    if type(raw) is not bytes or len(raw)>MAX_BYTES:
        raise CommunicationError("INVALID_RESPONSE","Response exceeds the bounded JSON profile.")
    try:
        data=json.loads(raw.decode("utf-8"),object_pairs_hook=_unique,parse_float=_no_float,parse_constant=_no_float)
        encode_canonical(data)
    except (UnicodeError,ValueError,ValueContractError,RecursionError) as exc:
        raise CommunicationError("INVALID_RESPONSE","Response is outside the JSON value profile.") from exc
    return data
