"""Minimal device/event-bound records; no credentials, PII or arbitrary payload."""
from dataclasses import dataclass,field
from ..values import parse_id,MAX_MINOR
from .errors import OfflineError

OFFLINE_ACTIONS=("reg.badge.checkin",)
_CODES={"CONFIRMED","REVISION_CONFLICT","LEASE_REVOKED","LEASE_EXPIRED","RESOURCE_DENIED","KEY_CONFLICT"}


def _ids(*items):
    try:
        for item in items:parse_id(item)
    except ValueError as exc:raise OfflineError("OFFLINE_ID","Canonical offline identifiers required.") from exc


def epoch(value):
    return type(value) is int and 0<=value<=MAX_MINOR


@dataclass(frozen=True)
class DeviceScope:
    device_id:str=field(repr=False)
    actor_id:str=field(repr=False)
    organization_id:str=field(repr=False)
    event_id:str=field(repr=False)

    def __post_init__(self):
        _ids(self.device_id,self.actor_id,self.organization_id,self.event_id)

    def wire(self):
        return {"device_id":self.device_id,"actor_id":self.actor_id,
                "organization_id":self.organization_id,"event_id":self.event_id}


@dataclass(frozen=True)
class OfflineLease:
    id:str=field(repr=False)
    scope:DeviceScope
    issued_at:int
    expires_at:int
    actions:tuple[str,...]

    def __post_init__(self):
        _ids(self.id)
        if (type(self.scope) is not DeviceScope or not epoch(self.issued_at) or not epoch(self.expires_at)
            or not 0<self.expires_at-self.issued_at<=28800 or type(self.actions) is not tuple
            or not self.actions or any(type(x) is not str or x not in OFFLINE_ACTIONS for x in self.actions)
            or len(set(self.actions))!=len(self.actions)):
            raise OfflineError("LEASE_INVALID","Invalid bounded offline lease.")

    def active(self,now):
        return epoch(now) and self.issued_at<=now<self.expires_at

    def wire(self):
        return {"id":self.id,"scope":self.scope.wire(),"issued_at":self.issued_at,
                "expires_at":self.expires_at,"actions":list(self.actions)}


@dataclass(frozen=True)
class QueueOperation:
    id:str=field(repr=False)
    resource_id:str=field(repr=False)
    action:str
    expected_revision:int
    created_at:int
    status:str="pending"
    result_revision:int|None=None
    result_code:str|None=None

    def __post_init__(self):
        _ids(self.id,self.resource_id)
        if self.action not in OFFLINE_ACTIONS or not epoch(self.expected_revision) or not epoch(self.created_at):
            raise OfflineError("QUEUE_OPERATION","Invalid queued operation.")
        if self.status=="pending":
            if self.result_revision is not None or self.result_code is not None:
                raise OfflineError("QUEUE_OPERATION","Pending record cannot claim result.")
        else:
            SyncOutcome(self.id,self.status,self.result_code,self.result_revision)

    def wire(self):
        return {"id":self.id,"resource_id":self.resource_id,"action":self.action,
                "expected_revision":self.expected_revision,"created_at":self.created_at,
                "status":self.status,"result_revision":self.result_revision,"result_code":self.result_code}

    @classmethod
    def from_wire(cls,data):
        if type(data) is not dict or set(data)!={"id","resource_id","action","expected_revision","created_at","status","result_revision","result_code"}:
            raise OfflineError("QUEUE_OPERATION","Invalid persisted operation profile.")
        return cls(**data)


@dataclass(frozen=True)
class SyncOutcome:
    operation_id:str=field(repr=False)
    status:str
    code:str
    revision:int|None

    def __post_init__(self):
        _ids(self.operation_id)
        if type(self.code) is not str or self.code not in _CODES or self.status not in ("confirmed","conflict","rejected"):
            raise OfflineError("SYNC_OUTCOME","Invalid provider outcome.")
        if self.status=="confirmed":
            valid=self.code=="CONFIRMED" and epoch(self.revision)
        elif self.status=="conflict":
            valid=self.code=="REVISION_CONFLICT" and epoch(self.revision)
        else:
            valid=self.code not in ("CONFIRMED","REVISION_CONFLICT") and self.revision is None
        if not valid:raise OfflineError("SYNC_OUTCOME","Inconsistent provider outcome.")
