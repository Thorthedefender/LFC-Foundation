"""Owning synthetic receipt projection across Reg, Website and Android.

python round4_successor_receipt_projection_integration.py FOUNDATION REG WEBSITE ANDROID
Only recorded disposable fixture rows and owning synthetic attendee session;
no payment, badge, live identity, host or deployment operation. Historical
fixture remains unchanged; this witness uses current coherent receipt reads.
"""
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import shutil
import subprocess
import sys
import unittest
from importlib.resources import files

if len(sys.argv)!=5:raise SystemExit(__doc__)
foundation,reg,website,android=[Path(p).resolve() for p in sys.argv[1:]]
sys.path[:0]=[str(p/"src") for p in (foundation,reg,website)]
sys.argv[:]=sys.argv[:1]

from lfc_foundation.contracts import compile_contract,validate_payload
from lfc_foundation.data import LocalStore,StoreConfig
from lfc_foundation.values import new_id
from lfc_foundation.config import Config
from lfc_foundation.identity import SyntheticAuthority,TrustPolicy
from reg_system.identity import AttendeeAuthority
from reg_system.domain import EventScope,migrate
from reg_system.portal.domain import Portal
from website.presentation.registration import receipt_page

START="2027-01-01T00:00:00.000Z"
END="2027-12-01T00:00:00.000Z"
CONTRACT=compile_contract(json.loads(files("website.integration").joinpath("reg-portal-v1.json").read_text()))

class ReceiptProjectionIntegration(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        temp=TemporaryDirectory();cls.addClassCleanup(temp.cleanup)
        cls.classes=Path(temp.name)/"classes";cls.classes.mkdir()
        compiler=[shutil.which("javac")] if shutil.which("javac") else ["java","-m","jdk.compiler/com.sun.tools.javac.Main"]
        subprocess.run(compiler+["-sourcepath",str(android/"src/main/java"),"-d",str(cls.classes),
                                str(Path(__file__).with_name("Round4ReceiptProjectionProbe.java"))],check=True,timeout=60)

    def setUp(self):
        temp=TemporaryDirectory();self.addCleanup(temp.cleanup)
        self.root=Path(temp.name)
        self.store=LocalStore(StoreConfig(self.root/"reg","LFC-Reg-System","test"))
        self.addCleanup(self.store.close);migrate(self.store)
        trust=TrustPolicy("https://attendee.synthetic.invalid","lfc-reg-api","attendee")
        issuer=SyntheticAuthority(Config(profile="test"),trust,clock=lambda:1800000000)
        class Introspector:
            def inspect(self,token):
                claims=issuer.inspect(token);claims["lfc_account_verified"]=True
                return claims
        self.auth=AttendeeAuthority(self.store,trust,Introspector(),clock=lambda:1800000000)
        self.token=issuer.issue(new_id(),"reg.attendee.read-self reg.order.read-self").access
        self.actor=self.auth.onboard(self.token)
        self.session=self.auth.open_session(self.token,"website-attendee")
        self.scope=EventScope(new_id(),new_id())
        org,event=self.scope.org_id,self.scope.event_id
        with self.store.transaction() as db:
            db.execute("INSERT INTO event_refs VALUES(?,?,?,?,?,?,?,?,?)",(event,org,"Fixture event",START,END,"published",1,"1.0.0",START))
            db.execute("INSERT INTO fee_policies VALUES(?,?,?,?,?)",(org,event,1,0,0))
        self.portal=Portal(self.auth,clock=lambda:1800000000)

    def order(self,*,free=False,pending=False,refund=0,items=True):
        org,event=self.scope.org_id,self.scope.event_id
        order,cart,pool,tier,hold=[new_id() for _ in range(5)]
        subtotal,tax,fee=(0,0,0) if free else (2400,200,50)
        total=subtotal+tax+fee
        with self.store.transaction() as db:
            db.execute("INSERT INTO carts VALUES(?,?,?,?,?)",(cart,org,event,self.actor,"checked-out"))
            db.execute("INSERT INTO reg_orders VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                       (order,cart,org,event,self.actor,subtotal,0,tax,fee,total,1,END,"pending" if pending else "confirmed",START))
            if items:
                db.execute("INSERT INTO ticket_pools VALUES(?,?,?,?,?)",(pool,org,event,"Fixture pool",100))
                db.execute("INSERT INTO ticket_tiers VALUES(?,?,?,?,?,?,?,?,?)",
                           (tier,org,event,pool,"Weekend fixture",subtotal//2,START,END,"verified-attendee"))
                db.execute("INSERT INTO ticket_holds VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                           (hold,org,event,self.actor,tier,pool,2,None,None,subtotal,0,subtotal,END,"held"))
                db.execute("INSERT INTO order_lines VALUES(?,?,?,?,?,?,?,?,?)",(order,hold,tier,pool,2,None,subtotal,0,subtotal))
            if not free:
                db.execute("INSERT INTO payment_intents VALUES(?,?,?,?,?,?,?,?,?,?,?)",
                           (new_id(),org,event,order,self.actor,total,0 if pending else total,refund,1,
                            "pending" if pending else "refunded" if refund==total else "captured",new_id()))
        return order

    def render(self,order):
        # Actual owning synthetic session; no override of read or receipt logic.
        before=self.store.connection.total_changes
        data=self.portal.order_view(self.session.secret,self.token,self.session.client,self.scope,order)
        self.assertEqual(self.store.connection.total_changes,before)
        validate_payload(CONTRACT.operation("orderView").responses["200"],data)
        raw=self.root/"receipt.json";raw.write_text(json.dumps(data))
        mobile=subprocess.run(["java","-cp",str(self.classes),"lfc.android.Round4ReceiptProjectionProbe",str(raw),order],
                              check=True,capture_output=True,text=True,timeout=20).stdout
        return data,receipt_page(data).decode(),mobile

    def test_free_training_receipt(self):
        data,web,mobile=self.render(self.order(free=True))
        self.assertTrue(data["receipt_available"]);self.assertEqual(data["payment_status"],"not-required")
        self.assertEqual(data["net_paid_minor"],0)
        self.assertIn("<dt>Net paid</dt><dd>$0.00 USD</dd>",web)
        self.assertIn("net paid: USD 0.00",mobile)
        self.assertIn("Weekend fixture",web);self.assertIn("Weekend fixture × 2",mobile)

    def test_captured_record_breakdown(self):
        data,web,mobile=self.render(self.order())
        self.assertEqual(data["total_minor"],2650)
        self.assertEqual(data["items"][0]["quantity"],2)
        for label,value in (("Subtotal","24.00"),("Tax","2.00"),("Fees","0.50"),("Total","26.50"),("Captured","26.50"),("Net paid","26.50")):
            self.assertIn(f"<dt>{label}</dt><dd>${value} USD</dd>",web)
        for label,value in (("subtotal","24.00"),("tax","2.00"),("fee","0.50"),("total","26.50"),("captured","26.50"),("net paid","26.50")):
            self.assertIn(f"{label}: USD {value}",mobile)

    def test_recorded_refund(self):
        data,web,mobile=self.render(self.order(refund=500))
        self.assertEqual(data["net_paid_minor"],2150)
        self.assertEqual(data["payment_status"],"captured")
        self.assertIn("<dt>Refunded</dt><dd>$5.00 USD</dd>",web)
        self.assertIn("<dt>Net paid</dt><dd>$21.50 USD</dd>",web)
        self.assertIn("refunded: USD 5.00",mobile);self.assertIn("net paid: USD 21.50",mobile)

    def test_full_refund(self):
        data,web,mobile=self.render(self.order(refund=2650))
        self.assertEqual(data["payment_status"],"refunded")
        self.assertEqual(data["net_paid_minor"],0)
        self.assertIn("<dt>Net paid</dt><dd>$0.00 USD</dd>",web)
        self.assertIn("net paid: USD 0.00",mobile)

    def test_pending_receipt_unavailable(self):
        data,web,mobile=self.render(self.order(pending=True))
        self.assertFalse(data["receipt_available"])
        for display in (web,mobile):self.assertIn("Receipt not yet available.",display)
        self.assertNotIn("Receipt line items",web);self.assertNotIn("Authoritative TEST receipt",mobile)

if __name__=="__main__":unittest.main()
