from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from threading import Barrier
import unittest
from lfc_foundation.config import Config
from lfc_foundation.values import Money,new_id,MAX_MINOR
from lfc_foundation.payments import PaymentSimulator,PaymentScope,PaymentError,Fault,Journal,allocate,round_ratio,reconcile


def scope():return PaymentScope(new_id(),new_id(),new_id())
def money(amount):return Money(amount,"USD")


class MoneyTests(unittest.TestCase):
    def test_exact_rounding(self):
        self.assertEqual(round_ratio(money(1),1,2),money(1))
        self.assertEqual(round_ratio(money(-1),1,2),money(-1))
        self.assertEqual(round_ratio(money(100),333,1000),money(33))
        self.assertEqual(round_ratio(money(100),335,1000),money(34))
        for call in (lambda:round_ratio(money(MAX_MINOR),2,1),lambda:round_ratio(money(1),1,0),lambda:round_ratio(money(1),True,1)):
            with self.assertRaises(PaymentError):call()

    def test_largest_remainder(self):
        self.assertEqual(allocate(money(10),(1,1,1)),(money(4),money(3),money(3)))
        self.assertEqual(allocate(money(5),(0,1,2)),(money(0),money(2),money(3)))
        self.assertEqual(sum(x.amount_minor for x in allocate(money(MAX_MINOR),(3,7,5))),MAX_MINOR)
        for values in ((0,0),(),(-1,1),(True,2)):
            with self.assertRaises(PaymentError):allocate(money(5),values)


class SimulatorTests(unittest.TestCase):
    def setUp(self):
        self.sim=PaymentSimulator(Config(profile="test"))
        self.scope=scope()

    def authorize(self,amount=2500):
        return self.sim.authorize(self.scope,money(amount),new_id())

    def capture(self,amount=2500):
        a=self.authorize(amount)
        return self.sim.capture(self.scope,a.id,new_id())

    def test_test_only(self):
        for profile in ("local","production"):
            with self.assertRaises(PaymentError):PaymentSimulator(Config(profile=profile))
        with self.assertRaises(PaymentError):self.sim.authorize(self.scope,money(0),new_id())

    def test_authorize_capture_partial_refund_balanced(self):
        a=self.authorize()
        self.assertEqual(a.state,"authorized")
        self.assertEqual(self.sim.journals(),())
        c=self.sim.capture(self.scope,a.id,new_id())
        self.assertEqual(c.captured,money(2500))
        r=self.sim.refund(self.scope,c.id,money(1000),new_id())
        self.assertEqual(r.refundable,money(1500))
        with self.assertRaises(PaymentError):self.sim.refund(self.scope,c.id,money(1501),new_id())
        r=self.sim.refund(self.scope,c.id,money(1500),new_id())
        self.assertEqual(r.state,"refunded")
        self.assertEqual(r.refundable,money(0))
        for j in self.sim.journals():
            self.assertEqual(sum(x.amount_minor for _,x in j.postings),0)
        self.assertEqual(len(self.sim.journals()),3)
        self.assertTrue(reconcile(self.sim.settlement_events(),self.sim.settlement_events()[::-1])["reconciled"])

    def test_void_and_decline(self):
        d=self.sim.authorize(self.scope,money(100),new_id(),fault=Fault.DECLINE)
        self.assertEqual(d.state,"declined")
        with self.assertRaises(PaymentError):self.sim.capture(self.scope,d.id,new_id())
        a=self.authorize(100)
        v=self.sim.void(self.scope,a.id,new_id())
        self.assertEqual(v.state,"voided")
        self.assertEqual(self.sim.journals(),())
        with self.assertRaises(PaymentError):self.sim.capture(self.scope,v.id,new_id())

    def test_idempotency_and_unknown_outcome(self):
        key=new_id()
        with self.assertRaises(PaymentError) as e:self.sim.authorize(self.scope,money(200),key,fault=Fault.TIMEOUT_AFTER)
        self.assertEqual(e.exception.code,"OUTCOME_UNKNOWN")
        a=self.sim.authorize(self.scope,money(200),key)
        with self.assertRaises(PaymentError) as e:self.sim.authorize(self.scope,money(201),key)
        self.assertEqual(e.exception.code,"IDEMPOTENCY_CONFLICT")
        with self.assertRaises(PaymentError):self.authorize(200)
        ckey=new_id()
        with self.assertRaises(PaymentError):self.sim.capture(self.scope,a.id,ckey,fault=Fault.TIMEOUT_BEFORE)
        self.assertEqual(self.sim.status(self.scope,a.id).state,"authorized")
        with self.assertRaises(PaymentError):self.sim.capture(self.scope,a.id,ckey,fault=Fault.TIMEOUT_AFTER)
        result=self.sim.capture(self.scope,a.id,ckey)
        self.assertEqual(result.state,"captured")
        self.assertEqual(len(self.sim.journals()),1)
        with self.assertRaises(PaymentError):self.sim.capture(self.scope,a.id,new_id())
        refund_key=new_id()
        self.sim.refund(self.scope,a.id,money(100),refund_key)
        self.sim.refund(self.scope,a.id,money(100),refund_key)
        self.assertEqual(len(self.sim.journals()),2)

    def test_cross_scope_and_reconciliation_exceptions(self):
        a=self.capture()
        with self.assertRaises(PaymentError):self.sim.refund(scope(),a.id,money(1),new_id())
        expected=self.sim.settlement_events()
        self.assertEqual(reconcile(expected,())["missing"],1)
        self.assertEqual(reconcile(expected,expected+expected)["duplicate_ids"],1)
        self.assertEqual(reconcile(expected,(replace(expected[0],amount=money(1)),))["mismatched"],1)
        unknown=replace(expected[0],id=new_id())
        result=reconcile(expected,(unknown,))
        self.assertEqual(result["unexpected"],1);self.assertFalse(result["reconciled"])
        result=reconcile(expected,(expected[0],replace(expected[0],amount=money(1))))
        self.assertEqual(result["matched"],0)

    def test_journal_rejects_unbalanced(self):
        self.capture()
        j=self.sim.journals()[0]
        with self.assertRaises(PaymentError):replace(j,postings=(("synthetic_clearing",money(2500)),("synthetic_sales",money(-2499))))

    def test_concurrent_refund_bound(self):
        a=self.capture(100);barrier=Barrier(2)
        def refund():
            barrier.wait(timeout=2)
            try:self.sim.refund(self.scope,a.id,money(70),new_id());return "ok"
            except PaymentError as e:return e.code
        with ThreadPoolExecutor(max_workers=2) as pool:
            results=[f.result(timeout=4) for f in [pool.submit(refund),pool.submit(refund)]]
        self.assertEqual(sorted(results),["REFUND_LIMIT","ok"])
        self.assertEqual(self.sim.status(self.scope,a.id).refunded,money(70))

    def test_capacity_no_unbounded_work(self):
        sim=PaymentSimulator(Config(profile="test"),capacity=1)
        a=sim.authorize(self.scope,money(1),new_id())
        with self.assertRaises(PaymentError):sim.capture(self.scope,a.id,new_id())
        self.assertEqual(sim.journals(),())
