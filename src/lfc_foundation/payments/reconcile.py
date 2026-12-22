"""Pure comparison of synthetic expected vs supplied settlement evidence."""
from .errors import PaymentError
from .models import SettlementEvent


def reconcile(expected:tuple[SettlementEvent,...],actual:tuple[SettlementEvent,...])->dict:
    for values in (expected,actual):
        if type(values) is not tuple or len(values)>8192 or any(type(x) is not SettlementEvent for x in values):
            raise PaymentError("SETTLEMENT_INVALID","Bounded synthetic settlement events required.")
    wanted={e.id:e for e in expected}
    if len(wanted)!=len(expected) or len({e.journal_id for e in expected})!=len(expected):
        raise PaymentError("SETTLEMENT_INVALID","Expected entries must be unique.")
    seen=set();matched=set();mismatch=set();unexpected=set();duplicates=set()
    for event in actual:
        if event.id in seen:
            duplicates.add(event.id)
        seen.add(event.id)
        if event.id not in wanted:
            unexpected.add(event.id)
        elif event != wanted[event.id]:
            mismatch.add(event.id)
        else:
            matched.add(event.id)
    # Any conflicting duplicate invalidates that ID even when a matching event exists.
    matched-=mismatch
    missing=set(wanted)-seen
    return {"matched":len(matched),"missing":len(missing),"unexpected":len(unexpected),
            "mismatched":len(mismatch),"duplicate_ids":len(duplicates),
            "reconciled":not (missing or unexpected or mismatch or duplicates) and len(matched)==len(wanted)}
