import sys
if len(sys.argv)!=2:raise SystemExit("Expected package path.")
sys.path.insert(0,sys.argv[1])
from lfc_foundation.config import Config
from lfc_foundation.values import Money,new_id
from lfc_foundation.payments import PaymentSimulator,PaymentScope,reconcile
sim=PaymentSimulator(Config(profile="test"));scope=PaymentScope(new_id(),new_id(),new_id())
attempt=sim.authorize(scope,Money(123,"USD"),new_id())
capture=sim.capture(scope,attempt.id,new_id())
sim.refund(scope,capture.id,Money(23,"USD"),new_id())
if not reconcile(sim.settlement_events(),sim.settlement_events())["reconciled"]:raise SystemExit("Synthetic reconciliation failed.")
print("Packaged synthetic payment fixture passed.")
