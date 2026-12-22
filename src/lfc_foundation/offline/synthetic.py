"""Test-only authoritative synchronization fixture; no server or production grants."""
from threading import Lock
from dataclasses import asdict
from ..config import Config,ConfigError,validate_config
from ..values import parse_id
from .models import OfflineLease,DeviceScope,QueueOperation,SyncOutcome,epoch
from .errors import OfflineError


class SyntheticSyncProvider:
    def __init__(self,config:Config):
        if type(config) is not Config or config.profile!="test":
            raise OfflineError("SYNTHETIC_ONLY","Explicit test profile required.")
        try:validate_config(asdict(config))
        except ConfigError as exc:raise OfflineError('SYNTHETIC_ONLY','Invalid test profile.') from exc
        self._leases={}
        self._revoked=set()
        self._resources={}
        self._outcomes={}
        self._lock=Lock()

    def register_lease(self,lease:OfflineLease):
        if type(lease) is not OfflineLease:raise OfflineError("LEASE_INVALID","Trusted fixture lease required.")
        with self._lock:
            if lease.id in self._leases or len(self._leases)>=256:raise OfflineError("LEASE_INVALID","Duplicate/capacity lease.")
            self._leases[lease.id]=lease

    def register_resource(self,scope:DeviceScope,resource_id,revision):
        parse_id(resource_id)
        if type(scope) is not DeviceScope or not epoch(revision):raise OfflineError("RESOURCE_INVALID","Invalid fixture resource.")
        with self._lock:
            key=(scope.organization_id,scope.event_id,resource_id)
            if key in self._resources or len(self._resources)>=1024:raise OfflineError("RESOURCE_INVALID","Duplicate/capacity resource.")
            self._resources[key]=revision

    def revoke(self,lease_id):
        parse_id(lease_id)
        with self._lock:
            if lease_id not in self._leases:raise OfflineError("LEASE_INVALID","Unknown fixture lease.")
            self._revoked.add(lease_id)

    def revision(self,scope,resource_id):
        with self._lock:
            return self._resources.get((scope.organization_id,scope.event_id,resource_id))

    def apply(self,lease,op,*,now):
        if type(lease) is not OfflineLease or type(op) is not QueueOperation or op.status!="pending":
            raise OfflineError("SYNC_INPUT","Invalid fixture request.")
        with self._lock:
            def rejected(code):return SyncOutcome(op.id,"rejected",code,None)
            if self._leases.get(lease.id)!=lease or lease.id in self._revoked:return rejected("LEASE_REVOKED")
            if not lease.active(now) or not lease.issued_at<=op.created_at<=now or op.created_at>=lease.expires_at:return rejected("LEASE_EXPIRED")
            if op.action not in lease.actions:return rejected("RESOURCE_DENIED")
            scope=lease.scope
            key=(scope.organization_id,scope.event_id,scope.actor_id,scope.device_id,op.id)
            prior=self._outcomes.get(key)
            if prior is not None:
                return prior[1] if prior[0]==op else rejected("KEY_CONFLICT")
            resource=(scope.organization_id,scope.event_id,op.resource_id)
            current=self._resources.get(resource)
            if current is None:return rejected("RESOURCE_DENIED")
            if len(self._outcomes)>=4096:raise OfflineError("SYNC_CAPACITY","Fixture outcome capacity reached.")
            if current!=op.expected_revision:
                outcome=SyncOutcome(op.id,"conflict","REVISION_CONFLICT",current)
            else:
                if not epoch(current+1):raise OfflineError("SYNC_CAPACITY","Resource revision limit reached.")
                self._resources[resource]=current+1
                outcome=SyncOutcome(op.id,"confirmed","CONFIRMED",current+1)
            self._outcomes[key]=(op,outcome)
            return outcome
