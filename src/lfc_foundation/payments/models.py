"""Immutable synthetic payment interface values, no account/card fields."""
from dataclasses import dataclass,field
from ..values import Money,parse_id
from .errors import PaymentError


def _id(value):
    try:parse_id(value)
    except ValueError as exc:raise PaymentError("PAYMENT_ID","Invalid canonical synthetic payment reference.") from exc


@dataclass(frozen=True)
class PaymentScope:
    organization_id:str=field(repr=False)
    event_id:str=field(repr=False)
    order_id:str=field(repr=False)
    def __post_init__(self):
        for value in (self.organization_id,self.event_id,self.order_id):_id(value)


@dataclass(frozen=True)
class Attempt:
    id:str
    scope:PaymentScope
    authorized:Money
    captured:Money
    refunded:Money
    state:str

    def __post_init__(self):
        _id(self.id)
        if type(self.scope) is not PaymentScope or any(type(x) is not Money for x in (self.authorized,self.captured,self.refunded)):
            raise PaymentError("PAYMENT_STATE","Invalid synthetic attempt.")
        if len({x.currency for x in (self.authorized,self.captured,self.refunded)})!=1:
            raise PaymentError("PAYMENT_STATE","Currency mismatch.")
        a,c,r=(x.amount_minor for x in (self.authorized,self.captured,self.refunded))
        if (not 0<=r<=c<=a or self.state not in ("authorized","declined","captured","voided","refunded")):
            raise PaymentError("PAYMENT_STATE","Invalid attempt amounts or state.")
        if ((self.state=="authorized" and (a<=0 or c!=0)) or
            (self.state in ("declined","voided") and (a!=0 or c!=0)) or
            (self.state=="captured" and (c<=0 or r>=c or a!=c)) or
            (self.state=="refunded" and (c<=0 or r!=c or a!=c))):
            raise PaymentError("PAYMENT_STATE","State inconsistent with exact amounts.")

    @property
    def refundable(self):
        return self.captured.subtract(self.refunded)


@dataclass(frozen=True)
class Journal:
    id:str
    attempt_id:str
    scope:PaymentScope
    kind:str
    amount:Money
    postings:tuple[tuple[str,Money],...]

    def __post_init__(self):
        _id(self.id);_id(self.attempt_id)
        if type(self.scope) is not PaymentScope or self.kind not in ("capture","refund") or type(self.amount) is not Money or self.amount.amount_minor<=0 or type(self.postings) is not tuple or len(self.postings)!=2:
            raise PaymentError("LEDGER_INVALID","Invalid synthetic journal.")
        if not all(type(pair) is tuple and len(pair)==2 and pair[0] in ("synthetic_clearing","synthetic_sales")
                   and type(pair[1]) is Money and pair[1].currency==self.amount.currency for pair in self.postings):
            raise PaymentError("LEDGER_INVALID","Invalid journal postings.")
        values=dict(self.postings)
        sign=1 if self.kind=="capture" else -1
        if set(values)!={"synthetic_clearing","synthetic_sales"} or values["synthetic_clearing"].amount_minor!=sign*self.amount.amount_minor or values["synthetic_sales"].amount_minor!=-sign*self.amount.amount_minor:
            raise PaymentError("LEDGER_UNBALANCED","Synthetic journal must balance and match event amount.")


@dataclass(frozen=True)
class SettlementEvent:
    id:str
    attempt_id:str
    journal_id:str
    scope:PaymentScope
    kind:str
    amount:Money
    def __post_init__(self):
        for v in (self.id,self.attempt_id,self.journal_id):_id(v)
        if type(self.scope) is not PaymentScope or self.kind not in ("capture","refund") or type(self.amount) is not Money or self.amount.amount_minor<=0:
            raise PaymentError("SETTLEMENT_INVALID","Invalid synthetic settlement event.")
