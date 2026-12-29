"""Read-only public catalog witness from disposable Reg to Website and Android.

python round4_catalog_projection_integration.py FOUNDATION REG WEBSITE ANDROID
No network, real identity, reservation or payment is exercised.
"""
import json
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
from importlib.resources import files
from unittest.mock import patch
import shutil
import subprocess
import sys
import unittest

if len(sys.argv)!=5:raise SystemExit(__doc__)
foundation,reg,website,android=[Path(p).resolve() for p in sys.argv[1:]]
sys.path[:0]=[str(p/"src") for p in (foundation,reg,website)]
sys.argv[:]=sys.argv[:1]

from lfc_foundation.data import LocalStore,StoreConfig
from lfc_foundation.values import new_id
from reg_system.domain import EventScope,migrate
from reg_system.catalog import CatalogSales
from reg_system.webapi.provider import RegistrationProvider
from website.editorial.authority import Scope
from website.integration.registration import RegistrationClient
from website.presentation.registration import catalog_page,account_page

START="2027-01-01T00:00:00.000Z"
END="2027-12-01T00:00:00.000Z"
FUTURE="2027-02-01T00:00:00.000Z"

class CatalogProjection(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        tmp=TemporaryDirectory();cls.addClassCleanup(tmp.cleanup)
        cls.classes=Path(tmp.name)/"classes";cls.classes.mkdir()
        compiler=[shutil.which("javac")] if shutil.which("javac") else ["java","-m","jdk.compiler/com.sun.tools.javac.Main"]
        subprocess.run(compiler+["-sourcepath",str(android/"src/main/java"),"-d",str(cls.classes),
                        str(Path(__file__).with_name("Round4CatalogProjectionProbe.java"))],check=True,timeout=60)

    def setUp(self):
        tmp=TemporaryDirectory();self.addCleanup(tmp.cleanup)
        self.root=Path(tmp.name)
        self.store=LocalStore(StoreConfig(self.root/"reg","LFC-Reg-System","test"))
        self.addCleanup(self.store.close);migrate(self.store)
        self.a,self.b,self.empty=[EventScope(new_id(),new_id()) for _ in range(3)]
        self.actor=new_id();self.pools={}
        with self.store.transaction() as db:
            db.execute("INSERT INTO attendee_accounts VALUES(?,?,?,?,?,?)",(self.actor,"fixture","fixture","active",0,0))
            for scope in (self.a,self.b,self.empty):
                pool=new_id();self.pools[scope.event_id]=pool
                db.execute("INSERT INTO event_refs VALUES(?,?,?,?,?,?,?,?,?)",(scope.event_id,scope.org_id,"Fixture event",START,END,"published",1,"1.0.0",START))
                db.execute("INSERT INTO ticket_pools VALUES(?,?,?,?,?)",(pool,scope.org_id,scope.event_id,"Fixture pool",12))
        trust=SimpleNamespace(realm="attendee",audience="website-attendee",issuer="https://fixture.invalid")
        self.provider=RegistrationProvider(self.root/"reg",trust,None,None,profile="test",clock=lambda:1800000000)
        # The local public provider uses its actual public policy. Only the
        # external Staff event refresh is omitted; all event refs are fixtures.
        refresh=patch.object(CatalogSales,"_fresh");refresh.start();self.addCleanup(refresh.stop)

    def tier(self,scope,name,price=0,start=START):
        tier=new_id()
        with self.store.transaction() as db:
            db.execute("INSERT INTO ticket_tiers VALUES(?,?,?,?,?,?,?,?,?)",(tier,scope.org_id,scope.event_id,self.pools[scope.event_id],name,price,start,END,"verified-attendee"))
        return tier

    def hold(self,tier,count,state="held"):
        with self.store.transaction() as db:
            db.execute("INSERT INTO ticket_holds VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)",(new_id(),self.a.org_id,self.a.event_id,self.actor,tier,self.pools[self.a.event_id],count,None,None,0,0,0,END,state))

    def render(self,scope):
        status,data=self.provider.public(scope.org_id,scope.event_id)
        self.assertEqual(status,200)
        # Pass the exact provider response through the real Website catalog
        # validator, using a fixture transport with no network side effects.
        client=RegistrationClient.__new__(RegistrationClient)
        client.scope=Scope(scope.org_id,scope.event_id)
        client.manifest=json.loads(files("website.integration").joinpath("reg-registration-v1.json").read_text())
        client.client=SimpleNamespace(request=lambda *a,**k:SimpleNamespace(value=data))
        validated=client.catalog()
        web=catalog_page(validated).decode()
        account=account_page(SimpleNamespace(csrf="fixture"),{"orders":[]},validated,
                             {"profile":{"attendee_id":new_id(),"revision":1,"display_name":"Fixture"}}).decode()
        p=self.root/"catalog.json";p.write_text(json.dumps(validated))
        mobile=subprocess.run(["java","-cp",str(self.classes),"lfc.android.Round4CatalogProjectionProbe",str(p)],
                    check=True,capture_output=True,text=True,timeout=20).stdout
        return validated,web,account,mobile

    def test_shared_pool_and_price(self):
        a=self.tier(self.a,"Free fixture");b=self.tier(self.a,"Paid fixture",1250)
        data,web,account,mobile=self.render(self.a)
        self.assertEqual({r["remaining"] for r in data["tiers"]},{12})
        self.assertIn("$12.50 USD",web);self.assertIn("Free fixture",web)
        for tier,price in ((a,0),(b,1250)):
            self.assertIn(f"{tier}\t{price}\t12\t10",mobile)
            self.assertIn(f'value="{tier}"',account)
        self.assertEqual(account.count('max="10"'),2)
        self.assertIn("USD 12.50",mobile)

    def test_refresh_and_zero(self):
        a=self.tier(self.a,"One");b=self.tier(self.a,"Two")
        self.hold(a,10);self.hold(b,1)
        data,web,account,mobile=self.render(self.a)
        self.assertEqual({r["remaining"] for r in data["tiers"]},{1})
        self.assertEqual(account.count('max="1"'),2)
        self.assertIn(f"{b}\t0\t1\t1",mobile)
        self.hold(a,1)
        data,web,account,mobile=self.render(self.a)
        self.assertEqual({r["remaining"] for r in data["tiers"]},{0})
        self.assertEqual(web.count("Currently no tickets available."),2)
        self.assertNotIn("Reserve and add to cart",account)
        self.assertIn(f"{a}\t0\t0\t0",mobile)

    def test_selected_event_future_and_empty(self):
        a=self.tier(self.a,"Visible first");self.tier(self.a,"Future fixture",start=FUTURE)
        b=self.tier(self.b,"Visible second")
        for scope,wanted,other in ((self.a,a,b),(self.b,b,a)):
            data,web,account,mobile=self.render(scope)
            self.assertEqual([r["tier_id"] for r in data["tiers"]],[wanted])
            self.assertNotIn(other,mobile);self.assertNotIn("Future fixture",web)
        data,web,account,mobile=self.render(self.empty)
        self.assertEqual(data["tiers"],[]);self.assertEqual(mobile,"")
        self.assertIn("No tickets currently listed.",web)
        self.assertNotIn("Reserve and add to cart",account)

    def test_complete_bound_then_unavailable(self):
        for i in range(500):self.tier(self.a,"Tier "+str(i))
        data,web,account,mobile=self.render(self.a)
        self.assertEqual(len(data["tiers"]),500)
        self.assertEqual(web.count("<article>"),500)
        self.assertEqual(len(mobile.splitlines()),1500)
        self.tier(self.a,"Overflow fixture")
        self.assertEqual(self.provider.public(self.a.org_id,self.a.event_id),(503,{"code":"UNAVAILABLE"}))

if __name__=="__main__":unittest.main()
