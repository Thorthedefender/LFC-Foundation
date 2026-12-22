"""Encrypted local pending queue; provider remains authority."""
from dataclasses import replace
from threading import Lock

from ..values import new_id
from .errors import OfflineError,SyncUnavailable
from .models import QueueOperation,SyncOutcome
from .storage import EncryptedQueueStore


class OfflineQueue:
    def __init__(self,store:EncryptedQueueStore):
        if type(store) is not EncryptedQueueStore:
            raise OfflineError("QUEUE_CONFIG","Encrypted queue store required.")
        self.store=store
        self._revision,self._ops=store.load()
        self._lock=Lock()

    def snapshot(self):
        with self._lock:return self._ops

    def _persist(self,ops):
        revision=self.store.save(self._revision,ops)
        self._revision=revision;self._ops=ops

    def enqueue(self,action,resource_id,expected_revision,*,now,revoked=False):
        with self._lock:
            lease=self.store.lease
            if revoked is not False or not lease.active(now) or action not in lease.actions:
                raise OfflineError("LEASE_DENIED","Local offline lease does not permit queueing action.")
            if len(self._ops)>=256:raise OfflineError("QUEUE_CAPACITY","Local queue is full.")
            op=QueueOperation(new_id(),resource_id,action,expected_revision,now)
            self._persist((*self._ops,op))
            return op

    def sync(self,provider,*,now,revoked=False):
        with self._lock:
            lease=self.store.lease
            def pending():return sum(op.status=="pending" for op in self._ops)
            if revoked is not False or not lease.active(now):
                return {"processed":0,"pending":pending(),"code":"LEASE_DENIED"}
            if not callable(getattr(provider,"apply",None)):
                raise OfflineError("SYNC_PROVIDER","Owning provider adapter required.")
            processed=0
            for i,op in enumerate(self._ops):
                if op.status!="pending":continue
                try:
                    result=provider.apply(lease,op,now=now)
                except Exception:
                    # Unknown or lost reply leaves same operation ID pending for replay.
                    return {"processed":processed,"pending":pending(),"code":"SYNC_UNAVAILABLE"}
                if (type(result) is not SyncOutcome or result.operation_id!=op.id
                    or (result.status=='confirmed' and result.revision!=op.expected_revision+1)
                    or (result.status=='conflict' and result.revision==op.expected_revision)):
                    return {"processed":processed,"pending":pending(),"code":"SYNC_UNAVAILABLE"}
                confirmed=replace(op,status=result.status,result_revision=result.revision,result_code=result.code)
                updated=self._ops[:i]+(confirmed,)+self._ops[i+1:]
                self._persist(updated)
                processed+=1
            return {"processed":processed,"pending":pending(),"code":"SYNC_COMPLETE"}
