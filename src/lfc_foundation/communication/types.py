"""Request/response transport boundary, independent from the concrete adapter."""
from __future__ import annotations
from dataclasses import dataclass, field
from types import MappingProxyType
from typing import Mapping, Protocol

from .errors import CommunicationError, TransportError
from ..values.serialization import MAX_BYTES

_METHODS=frozenset({"GET","HEAD","POST","PUT","PATCH","DELETE"})


def validate_path(path):
    if (type(path) is not str or not path.startswith("/") or path.startswith("//")
        or len(path)>2048 or not path.isascii() or "#" in path or "\\" in path
        or any(ord(c)<33 or ord(c)==127 for c in path)):
        raise CommunicationError("INVALID_PATH","Expected bounded relative API path.")
    return path


def _header_map(values):
    if not isinstance(values,Mapping) or len(values)>24:
        raise CommunicationError("INVALID_HEADERS","Invalid transport header map.")
    result={}
    for k,v in values.items():
        if (type(k) is not str or not k or len(k)>64 or not k.isascii()
            or not all(c.isalnum() or c=="-" for c in k)
            or type(v) is not str or len(v)>4096 or not v.isascii()
            or any(ord(c)<32 or ord(c)==127 for c in v)):
            raise CommunicationError("INVALID_HEADERS","Invalid transport header.")
        lower=k.lower()
        if lower in result:
            raise CommunicationError("INVALID_HEADERS","Duplicate transport header.")
        result[lower]=v
    return MappingProxyType(result)


@dataclass(frozen=True)
class Request:
    method: str
    path: str=field(repr=False)
    headers: Mapping[str,str]=field(repr=False)
    body: bytes|None=field(default=None,repr=False)

    def __post_init__(self):
        if type(self.method) is not str or self.method not in _METHODS:
            raise CommunicationError("INVALID_METHOD","Unsupported request method.")
        validate_path(self.path)
        headers=_header_map(self.headers)
        # Transport controls authority and framing; callers cannot smuggle those headers.
        allowed={"accept","content-type","x-correlation-id","idempotency-key","authorization"}
        if not set(headers)<=allowed:
            raise CommunicationError("INVALID_HEADERS","Unsupported request header.")
        if self.body is not None and (type(self.body) is not bytes or len(self.body)>MAX_BYTES or self.method in ("GET","HEAD")):
            raise CommunicationError("INVALID_BODY","Unsupported or oversized request body.")
        object.__setattr__(self,"headers",headers)


@dataclass(frozen=True)
class Response:
    status: int
    headers: Mapping[str,str]=field(repr=False)
    body: bytes=field(repr=False)

    def __post_init__(self):
        if type(self.status) is not int or not 100 <= self.status <= 599:
            raise TransportError(transient=False)
        if type(self.body) is not bytes or len(self.body)>MAX_BYTES:
            raise TransportError(transient=False)
        object.__setattr__(self,"headers",_header_map(self.headers))


class Transport(Protocol):
    def send(self,request:Request,timeout:float)->Response: ...
