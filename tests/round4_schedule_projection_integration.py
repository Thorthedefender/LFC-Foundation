"""Local multi-repository public schedule witness; disposable synthetic data only.

Invoke with absolute or relative paths to exact source trees:
python round4_schedule_projection_integration.py FOUNDATION STAFF WEBSITE ANDROID
No server, signed artifact, login, or network is used.
"""
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import shutil
import subprocess
import sys
import unittest

if len(sys.argv) != 5:
    raise SystemExit(__doc__)
foundation, staff, website, android = [Path(p).resolve() for p in sys.argv[1:]]
sys.path[:0] = [str(p/"src") for p in (foundation,staff,website)]
sys.argv[:] = sys.argv[:1]

from lfc_foundation.data import LocalStore, StoreConfig
from lfc_foundation.values import new_id
from staff_system.domain import EventScope, StaffRepository, migrate
from staff_system.program.public import PublicProgramProvider
from website.presentation.operations import schedule_page

START="2027-01-01T00:00:00.000Z"
END="2027-01-04T00:00:00.000Z"


class PublicScheduleIntegration(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.build=TemporaryDirectory()
        cls.addClassCleanup(cls.build.cleanup)
        cls.classes=Path(cls.build.name)/"classes"
        cls.classes.mkdir()
        compiler=[shutil.which("javac")] if shutil.which("javac") else [
            "java","-m","jdk.compiler/com.sun.tools.javac.Main"]
        subprocess.run(compiler+["-sourcepath",str(android/"src/main/java"),
                                  "-d",str(cls.classes),
                                  str(Path(__file__).with_name("Round4ScheduleProjectionProbe.java"))],
                       check=True,timeout=60)

    def setUp(self):
        temp=TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root=Path(temp.name)
        self.store=LocalStore(StoreConfig(self.root/"staff","LFC-Staff-System","test"))
        self.addCleanup(self.store.close)
        migrate(self.store)
        repo=StaffRepository(self.store)
        org,con,venue=[new_id() for _ in range(3)]
        repo.create_organization(org,"Fixture org")
        repo.create_convention(org,con,"Fixture convention")
        repo.create_venue(org,venue,"Fixture venue")
        self.a,self.b,self.empty=[EventScope(org,new_id()) for _ in range(3)]
        self.rooms={}
        with self.store.transaction() as db:
            self.actor=new_id()
            db.execute("INSERT INTO staff_identities VALUES(?,?,?,1)",(self.actor,"fixture",self.actor))
        for scope,label in [(self.a,"Fixture first event"),(self.b,"Fixture second event"),(self.empty,"Fixture empty event")]:
            repo.create_edition(scope,con,venue,label,START,END)
            repo.transition(scope,0,"published")
            room=new_id()
            self.rooms[scope.edition_id]=room
            with self.store.transaction() as db:
                db.execute("INSERT INTO program_rooms VALUES(?,?,?,?,?)",
                           (room,org,scope.edition_id,"Fixture room",10))
        self.provider=PublicProgramProvider(self.root/"staff",profile="test")

    def item(self,scope,title,start,end,state="published"):
        app,item=new_id(),new_id()
        with self.store.transaction() as db:
            db.execute("INSERT INTO panel_applications VALUES(?,?,?,?,?,?,?,?,?)",
                       (app,scope.org_id,scope.edition_id,self.actor,title,"Fixture summary",60,"approved",None))
            db.execute("INSERT INTO program_items VALUES(?,?,?,?,?,?,?,?,?)",
                       (item,scope.org_id,scope.edition_id,app,self.rooms[scope.edition_id],start,end,state,0))
        return item

    def render(self,scope):
        status,data=self.provider.get(scope.edition_id)
        self.assertEqual(status,200)
        p=self.root/"public.json"
        p.write_text(json.dumps(data))
        mobile=subprocess.run(["java","-cp",str(self.classes),"lfc.android.Round4ScheduleProjectionProbe",
                               str(p),scope.edition_id,str(self.root/"cache")],
                              check=True,capture_output=True,text=True,timeout=20).stdout
        web=schedule_page(data,zone="UTC").decode()
        return data,web,mobile

    def test_consistent_public_projection(self):
        self.item(self.a,"Later session","2027-01-02T16:00:00.000Z","2027-01-02T17:00:00.000Z")
        self.item(self.a,"Earlier session","2027-01-01T23:30:00.000Z","2027-01-02T00:30:00.000Z")
        data,web,mobile=self.render(self.a)
        self.assertEqual([r["title"] for r in data["items"]],["Earlier session","Later session"])
        for display in (web,mobile):
            self.assertLess(display.index("Earlier session"),display.index("Later session"))
            self.assertIn("2027-01-02T00:30:00.000Z",display)
        self.assertIn("Sessions shown: 2",web)
        self.assertIn("2 of 2 published sessions",mobile)

    def test_selected_event_has_its_own_schedule(self):
        for scope,title in ((self.a,"First event session"),(self.b,"Second event session")):
            self.item(scope,title,"2027-01-02T16:00:00.000Z","2027-01-02T17:00:00.000Z")
        for scope,title in ((self.a,"First event session"),(self.b,"Second event session")):
            data,web,mobile=self.render(scope)
            self.assertEqual([r["title"] for r in data["items"]],[title])
            self.assertIn(title,web);self.assertIn(title,mobile)
            self.assertIn("1 of 1 published sessions",mobile)

    def test_refresh_reflects_fixture_publication_change(self):
        item=self.item(self.a,"Current session","2027-01-02T16:00:00.000Z","2027-01-02T17:00:00.000Z")
        self.assertIn("Current session",self.render(self.a)[2])
        # Direct fixture state change, not a test of owning write authority.
        with self.store.transaction() as db:
            db.execute("UPDATE program_items SET state='cancelled',revision=1 WHERE id=?",(item,))
        data,web,mobile=self.render(self.a)
        self.assertEqual(data["items"],[])
        self.assertIn("No published sessions",web)
        self.assertIn("0 of 0 published sessions",mobile)
        self.assertNotIn("Current session",mobile)

    def test_empty_event(self):
        data,web,mobile=self.render(self.empty)
        self.assertEqual(data["items"],[])
        self.assertIn("No published sessions",web)
        self.assertIn("No published sessions",mobile)
        self.assertIn("0 of 0 published sessions",mobile)


if __name__=="__main__":
    unittest.main()
