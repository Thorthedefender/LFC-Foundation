"""Strict allowlist structured events; sinks receive redacted canonical bytes only."""
from __future__ import annotations
from dataclasses import dataclass
from datetime import datetime,timezone
from threading import Lock
from collections import deque
import re

from ..governance.common import REPO_NAMES,semver
from ..values import encode_canonical,format_timestamp,parse_id,ValueContractError
from .catalog import CATALOG,EVENTS,SEVERITIES,OUTCOMES,HEALTH

_OP=re.compile(r"[a-z][a-z0-9_.-]{0,79}")
_ENVS={"local","test","staging","production"}
_MAX_EVENT_BYTES=4096
_MAX_DURATION=86_400_000


def _operation(value):
    return type(value) is str and _OP.fullmatch(value) is not None


def utc_now():
    t=datetime.now(timezone.utc)
    return t.replace(microsecond=t.microsecond//1000*1000)


@dataclass(frozen=True)
class DiagnosticConfig:
    service:str
    release:str
    environment:str
    operations:tuple[str,...]
    debug_enabled:bool=False

    def __post_init__(self):
        if (type(self.service) is not str or self.service not in REPO_NAMES or not semver(self.release)
            or type(self.environment) is not str or self.environment not in _ENVS
            or type(self.operations) is not tuple or len(self.operations)>128 or not all(_operation(x) for x in self.operations)
            or len(set(self.operations))!=len(self.operations) or type(self.debug_enabled) is not bool
            or (self.debug_enabled and self.environment not in ("local","test"))):
            raise ValueError("Invalid diagnostic configuration.")


@dataclass(frozen=True)
class EmitResult:
    accepted:bool
    code:str


class MemorySink:
    """Bounded ring of already-approved diagnostic bytes; tracks discarded count."""
    def __init__(self,capacity=128):
        if type(capacity) is not int or not 1<=capacity<=4096:raise ValueError("Invalid sink capacity.")
        self._data=deque(maxlen=capacity);self._lost=0;self._lock=Lock()

    def write(self,line):
        if type(line) is not bytes or not line.endswith(b"\n") or len(line)>_MAX_EVENT_BYTES:
            raise ValueError("Invalid event bytes.")
        with self._lock:
            if len(self._data)==self._data.maxlen:self._lost+=1
            self._data.append(line)

    def snapshot(self):
        with self._lock:return tuple(self._data),self._lost


class JsonLineSink:
    """Binary stream adapter; framing prevents multiline or unbounded entries."""
    def __init__(self,stream):
        if not callable(getattr(stream,"write",None)):raise ValueError("Invalid binary stream.")
        self._stream=stream;self._lock=Lock()

    def write(self,line):
        if type(line) is not bytes or not line.endswith(b"\n") or b"\n" in line[:-1] or b"\r" in line or len(line)>_MAX_EVENT_BYTES:
            raise ValueError("Invalid event bytes.")
        with self._lock:
            n=self._stream.write(line)
            if n!=len(line):raise OSError("Incomplete diagnostic write.")


class DiagnosticLogger:
    """Construct allowlisted event; no arbitrary request/response/log message."""
    def __init__(self,config:DiagnosticConfig,sink,*,clock=utc_now):
        if type(config) is not DiagnosticConfig or not callable(getattr(sink,"write",None)):
            raise ValueError("Invalid logger configuration.")
        self.config=config;self.sink=sink;self.clock=clock

    def emit(self, fields):
        if type(fields) is not dict:return EmitResult(False,"INVALID_EVENT")
        # Unknown fields discarded, not traversed. Known invalid fields fail closed.
        event=fields.get("event");level=fields.get("severity")
        if type(event) is not str or event not in EVENTS or type(level) is not str or level not in SEVERITIES:
            return EmitResult(False,"INVALID_EVENT")
        if level=="DEBUG" and not self.config.debug_enabled:
            return EmitResult(False,"DEBUG_DISABLED")
        result={"schema_version":1,"service":self.config.service,"release":self.config.release,
                "environment":self.config.environment,"event":event,"severity":level}
        try:
            result["timestamp"]=format_timestamp(self.clock())
            if "correlation_id" in fields:result["correlation_id"]=parse_id(fields["correlation_id"])
            for key,allowed in (("code",CATALOG),("outcome",OUTCOMES),("health",HEALTH),("operation",self.config.operations)):
                if key in fields:
                    value=fields[key]
                    if type(value) is not str or value not in allowed:return EmitResult(False,"INVALID_EVENT")
                    result[key]=value
            if "duration_ms" in fields:
                v=fields["duration_ms"]
                if type(v) is not int or not 0<=v<=_MAX_DURATION:return EmitResult(False,"INVALID_EVENT")
                result["duration_ms"]=v
            line=encode_canonical(result)+b"\n"
            if len(line)>_MAX_EVENT_BYTES:return EmitResult(False,"INVALID_EVENT")
        except Exception:
            return EmitResult(False,"INVALID_EVENT")
        try:self.sink.write(line)
        except Exception:return EmitResult(False,"SINK_UNAVAILABLE")
        return EmitResult(True,"EMITTED")
