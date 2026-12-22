"""Trusted provider policy-input contracts; never accepted directly from a client."""
from dataclasses import dataclass, field
from ..values import MAX_MINOR, parse_id
from ..identity import Principal
from ..governance.common import REPO_NAMES
from .vocabulary import POLICY_VERSION, VOCABULARY


def canonical(value):
    try:
        parse_id(value)
        return True
    except ValueError:
        return False


def epoch(value):
    return type(value) is int and 0<=value<=MAX_MINOR


def _ids(*values):
    if not all(canonical(x) for x in values):
        raise ValueError("Canonical scoped resource identifiers required.")


@dataclass(frozen=True)
class RequestScope:
    organization_id:str=field(repr=False)
    event_id:str=field(repr=False)
    def __post_init__(self):_ids(self.organization_id,self.event_id)


@dataclass(frozen=True)
class Resource:
    provider:str
    kind:str
    organization_id:str=field(repr=False)
    event_id:str=field(repr=False)
    id:str=field(repr=False)
    owner_actor_id:str|None=field(default=None,repr=False)
    department_id:str|None=field(default=None,repr=False)
    published:bool=False
    def __post_init__(self):
        _ids(self.organization_id,self.event_id,self.id)
        if type(self.provider) is not str or self.provider not in REPO_NAMES or type(self.kind) is not str or not self.kind:
            raise ValueError("Invalid provider resource.")
        for value in (self.owner_actor_id,self.department_id):
            if value is not None:_ids(value)
        if type(self.published) is not bool:raise ValueError("Invalid publication flag.")


@dataclass(frozen=True)
class Grant:
    actor_id:str=field(repr=False)
    realm:str
    organization_id:str=field(repr=False)
    event_id:str=field(repr=False)
    action:str
    effect:str
    expires_at:int
    department_id:str|None=field(default=None,repr=False)
    resource_id:str|None=field(default=None,repr=False)
    revoked:bool=False

    def __post_init__(self):
        _ids(self.actor_id,self.organization_id,self.event_id)
        for value in (self.department_id,self.resource_id):
            if value is not None:_ids(value)
        if (self.realm not in ("staff","attendee","service") or type(self.action) is not str
            or self.action not in VOCABULARY or self.effect not in ("allow","deny")
            or not epoch(self.expires_at) or type(self.revoked) is not bool):
            raise ValueError("Invalid scoped grant.")

    def matches(self,principal:Principal,action:str,resource:Resource,now:int)->bool:
        return (not self.revoked and self.expires_at>now and self.actor_id==principal.actor_id
                and self.realm==principal.realm and self.action==action
                and self.organization_id==resource.organization_id and self.event_id==resource.event_id
                and (self.department_id is None or self.department_id==resource.department_id)
                and (self.resource_id is None or self.resource_id==resource.id))


@dataclass(frozen=True)
class Approval:
    """Trusted owner-service approval evidence; provider atomically consumes it."""
    decision_id:str=field(repr=False)
    requester_id:str=field(repr=False)
    approver_id:str=field(repr=False)
    organization_id:str=field(repr=False)
    event_id:str=field(repr=False)
    resource_id:str=field(repr=False)
    action:str
    expires_at:int
    state:str

    def __post_init__(self):
        _ids(self.decision_id,self.requester_id,self.approver_id,self.organization_id,self.event_id,self.resource_id)
        if type(self.action) is not str or self.action not in VOCABULARY or not epoch(self.expires_at) or self.state not in ("approved","pending","revoked","consumed"):
            raise ValueError("Invalid approval record.")

    def matches(self,principal,action,resource,now):
        return (self.state=="approved" and self.expires_at>now and self.requester_id==principal.actor_id
                and self.approver_id!=self.requester_id and self.action==action
                and (self.organization_id,self.event_id,self.resource_id)==(resource.organization_id,resource.event_id,resource.id))


@dataclass(frozen=True)
class Decision:
    allowed:bool
    code:str
    action:str
    policy_version:str=POLICY_VERSION
    require_approval_consume:bool=False

    def as_dict(self):
        return {"allowed":self.allowed,"code":self.code,"action":self.action,
                "policy_version":self.policy_version,"require_approval_consume":self.require_approval_consume}
