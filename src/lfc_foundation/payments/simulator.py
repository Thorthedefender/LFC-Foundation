"""Bounded test-profile-only synthetic adapter. No external I/O or payment rails."""
from dataclasses import replace,asdict
from enum import Enum
from threading import Lock
from ..config import Config,ConfigError,validate_config
from ..values import Money,new_id,parse_id
from .errors import PaymentError
from .models import PaymentScope,Attempt,Journal,SettlementEvent


class Fault(str,Enum):
    APPROVE="approve"
    DECLINE="decline"
    TIMEOUT_BEFORE="timeout_before"
    TIMEOUT_AFTER="timeout_after"


class PaymentSimulator:
    def __init__(self,config:Config,*,capacity=256):
        if type(config) is not Config or config.profile!="test" or type(capacity) is not int or not 1<=capacity<=4096:
            raise PaymentError("SIMULATION_ONLY","Explicit test configuration required.")
        try:validate_config(asdict(config))
        except ConfigError as exc:raise PaymentError("SIMULATION_ONLY","Invalid test configuration.") from exc
        self._capacity=capacity
        self._attempts={}
        self._keys={}
        self._journals=[]
        self._events=[]
        self._lock=Lock()

    @staticmethod
    def _inputs(scope,key,amount=None):
        if type(scope) is not PaymentScope:
            raise PaymentError("PAYMENT_SCOPE","Valid synthetic order scope required.")
        try:parse_id(key)
        except ValueError as exc:raise PaymentError("PAYMENT_ID","Canonical operation key required.") from exc
        if amount is not None and (type(amount) is not Money or amount.amount_minor<=0):
            raise PaymentError("PAYMENT_AMOUNT","Positive exact synthetic amount required.")

    def _operation(self,scope,action,key,fingerprint,fault,apply):
        if type(fault) is not Fault:
            raise PaymentError("SIMULATION_FAULT","Unknown simulator scenario.")
        token=(scope,action,key)
        row=self._keys.get(token)
        if row is not None:
            if row[0]!=fingerprint:
                raise PaymentError("IDEMPOTENCY_CONFLICT","Synthetic operation key conflicts.")
            return row[1]
        if fault is Fault.TIMEOUT_BEFORE:
            raise PaymentError("TIMEOUT_BEFORE","Synthetic request timed out before applying state.")
        if len(self._keys)>=self._capacity:
            raise PaymentError("SIMULATION_CAPACITY","Synthetic fixture capacity reached.")
        result=apply()
        self._keys[token]=(fingerprint,result)
        if fault is Fault.TIMEOUT_AFTER:
            raise PaymentError("OUTCOME_UNKNOWN","Synthetic request timed out after mutation; reconcile or replay same key.")
        return result

    def authorize(self,scope:PaymentScope,amount:Money,key:str,*,fault=Fault.APPROVE)->Attempt:
        self._inputs(scope,key,amount)
        if type(amount) is not Money:raise PaymentError("PAYMENT_AMOUNT","Synthetic amount required.")
        with self._lock:
            def apply():
                if any(a.scope==scope and a.state in ("authorized","captured","refunded") for a in self._attempts.values()):
                    raise PaymentError("ORDER_ACTIVE","Synthetic order already has active or recognized attempt.")
                zero=Money(0,amount.currency)
                outcome=Attempt(new_id(),scope,zero if fault is Fault.DECLINE else amount,zero,zero,
                                "declined" if fault is Fault.DECLINE else "authorized")
                self._attempts[outcome.id]=outcome
                return outcome
            return self._operation(scope,"authorize",key,amount,fault,apply)

    @staticmethod
    def _check_attempt(attempt_id):
        try:parse_id(attempt_id)
        except ValueError as exc:raise PaymentError('PAYMENT_ID','Invalid attempt reference.') from exc

    def _attempt(self,scope,attempt_id):
        if type(scope) is not PaymentScope:raise PaymentError('PAYMENT_SCOPE','Invalid synthetic order scope.')
        self._check_attempt(attempt_id)
        attempt=self._attempts.get(attempt_id)
        if attempt is None or attempt.scope!=scope:
            raise PaymentError("PAYMENT_NOT_FOUND","Synthetic attempt unavailable for scope.")
        return attempt

    def status(self,scope,attempt_id):
        with self._lock:return self._attempt(scope,attempt_id)

    def _journal(self,attempt,amount,kind):
        sign=1 if kind=="capture" else -1
        entries=(("synthetic_clearing",Money(sign*amount.amount_minor,amount.currency)),
                 ("synthetic_sales",Money(-sign*amount.amount_minor,amount.currency)))
        journal=Journal(new_id(),attempt.id,attempt.scope,kind,amount,entries)
        event=SettlementEvent(new_id(),attempt.id,journal.id,attempt.scope,kind,amount)
        return journal,event

    def capture(self,scope,attempt_id,key,*,fault=Fault.APPROVE):
        self._inputs(scope,key)
        self._check_attempt(attempt_id)
        if fault is Fault.DECLINE:raise PaymentError("SIMULATION_FAULT","Decline scenario applies to authorization only.")
        with self._lock:
            def apply():
                a=self._attempt(scope,attempt_id)
                if a.state!="authorized":raise PaymentError("PAYMENT_STATE","Only authorized attempts may capture.")
                updated=replace(a,captured=a.authorized,state="captured")
                journal,event=self._journal(updated,a.authorized,"capture")
                self._attempts[a.id]=updated;self._journals.append(journal);self._events.append(event)
                return updated
            return self._operation(scope,"capture",key,attempt_id,fault,apply)

    def void(self,scope,attempt_id,key,*,fault=Fault.APPROVE):
        self._inputs(scope,key)
        if fault is Fault.DECLINE:raise PaymentError("SIMULATION_FAULT","Decline scenario applies to authorization only.")
        with self._lock:
            def apply():
                a=self._attempt(scope,attempt_id)
                if a.state!="authorized":raise PaymentError("PAYMENT_STATE","Only uncaptured authorized attempts may void.")
                updated=replace(a,authorized=Money(0,a.authorized.currency),state="voided")
                self._attempts[a.id]=updated
                return updated
            return self._operation(scope,"void",key,attempt_id,fault,apply)

    def refund(self,scope,attempt_id,amount,key,*,fault=Fault.APPROVE):
        self._inputs(scope,key,amount)
        self._check_attempt(attempt_id)
        if type(amount) is not Money:raise PaymentError("PAYMENT_AMOUNT","Synthetic refund amount required.")
        if fault is Fault.DECLINE:raise PaymentError("SIMULATION_FAULT","Decline scenario applies to authorization only.")
        with self._lock:
            def apply():
                a=self._attempt(scope,attempt_id)
                if a.state!="captured" or amount.currency!=a.captured.currency or amount.amount_minor>a.refundable.amount_minor:
                    raise PaymentError("REFUND_LIMIT","Invalid state, currency or refundable amount.")
                refunded=a.refunded.add(amount)
                updated=replace(a,refunded=refunded,state="refunded" if refunded==a.captured else "captured")
                journal,event=self._journal(updated,amount,"refund")
                self._attempts[a.id]=updated;self._journals.append(journal);self._events.append(event)
                return updated
            return self._operation(scope,"refund",key,(attempt_id,amount),fault,apply)

    def journals(self):
        with self._lock:return tuple(self._journals)

    def settlement_events(self):
        with self._lock:return tuple(self._events)
