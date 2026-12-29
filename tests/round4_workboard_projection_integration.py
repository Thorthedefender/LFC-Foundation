"""Local Staff19 owning read projection to all three Staff client renderers.

python round4_workboard_projection_integration.py FOUNDATION STAFF WEBSITE WINDOWS ANDROID
Disposable synthetic rows and fixed approved-fixture read boundary only.
No login, grant, mutation route, real credential, or network use.
"""
import json
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import shutil
import subprocess
import sys
import unittest

if len(sys.argv)!=6:raise SystemExit(__doc__)
foundation,staff,website,windows,android=[Path(p).resolve() for p in sys.argv[1:]]
sys.path[:0]=[str(p/"src") for p in (foundation,staff,website)]
sys.argv[:]=sys.argv[:1]

from lfc_foundation.data import LocalStore,StoreConfig
from lfc_foundation.values import new_id
from staff_system.domain import EventScope,StaffRepository,migrate
from staff_system.logistics.dashboard import Dashboard
from website.presentation.operations import staff_dashboard

START="2027-01-01T00:00:00.000Z"
END="2027-01-04T00:00:00.000Z"

def ident(n):return f"00000000-0000-4000-8000-{n:012x}"

class WorkboardProjectionIntegration(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        tmp=TemporaryDirectory();cls.addClassCleanup(tmp.cleanup)
        cls.build=Path(tmp.name);cls.classes=cls.build/"classes";cls.classes.mkdir()
        cls.exe=cls.build/"windows"
        compiler=[shutil.which("javac")] if shutil.which("javac") else ["java","-m","jdk.compiler/com.sun.tools.javac.Main"]
        probe=Path(__file__).resolve().parent
        subprocess.run(compiler+["-sourcepath",str(android/"src/main/java"),"-d",str(cls.classes),
                                str(probe/"Round4WorkboardProjectionProbe.java")],check=True,timeout=60)
        src=windows/"src"
        subprocess.run(["g++","-std=c++20","-O0","-ffunction-sections","-fdata-sections","-I"+str(src),
                        str(probe/"round4_workboard_projection_probe.cpp"),
                        *[str(src/"api"/(n+".cpp")) for n in ("workboard_workspace","operations","console","json")],
                        "-Wl,--gc-sections","-o",str(cls.exe)],check=True,timeout=90)

    def setUp(self):
        tmp=TemporaryDirectory();self.addCleanup(tmp.cleanup);self.root=Path(tmp.name)
        self.store=LocalStore(StoreConfig(self.root/"staff","LFC-Staff-System","test"))
        self.addCleanup(self.store.close);migrate(self.store)
        repo=StaffRepository(self.store);org,con,venue=[new_id() for _ in range(3)]
        repo.create_organization(org,"Fixture org");repo.create_convention(org,con,"Fixture convention")
        repo.create_venue(org,venue,"Fixture venue")
        self.a,self.b=[EventScope(org,new_id()) for _ in range(2)]
        self.actor=new_id();self.members={};self.depts={}
        with self.store.transaction() as db:db.execute("INSERT INTO staff_identities VALUES(?,?,?,1)",(self.actor,"fixture",self.actor))
        for scope in (self.a,self.b):
            event=scope.edition_id;repo.create_edition(scope,con,venue,"Fixture edition",START,END)
            self.members[event]=new_id();self.depts[event]=new_id()
            repo.create_department(scope,self.depts[event],"Fixture department")
            with self.store.transaction() as db:
                db.execute("INSERT INTO staff_memberships VALUES(?,?,?,?,?,?)",(self.members[event],self.actor,org,event,"volunteer","active"))
        self.dashboard=Dashboard(SimpleNamespace(store=self.store,authenticate=lambda _:SimpleNamespace(actor_id=self.actor),
                                 require=lambda *args:None,decision=lambda *args:SimpleNamespace(allowed=False)))

    def task(self,n,state,scope=None):
        scope=scope or self.a;event=scope.edition_id
        with self.store.transaction() as db:
            db.execute("INSERT INTO logistics_tasks VALUES(?,?,?,?,?,?,?,0)",(ident(n),scope.org_id,event,self.depts[event],self.members[event],"Fixture duty",state))
        return ident(n)

    def render(self,scope):
        before=self.store.connection.total_changes
        data=self.dashboard.view("fixture",scope)
        self.assertEqual(self.store.connection.total_changes,before)
        path=self.root/"workboard.json";path.write_text(json.dumps(data))
        web=staff_dashboard(data,notice="Fixture observation").decode()
        mobile=subprocess.run(["java","-cp",str(self.classes),"lfc.android.Round4WorkboardProjectionProbe",str(path),scope.edition_id],
                              check=True,capture_output=True,text=True,timeout=20).stdout
        desktop=subprocess.run([str(self.exe),str(windows/"config/staff-console-v1.json"),str(path),scope.org_id,scope.edition_id],
                              check=True,capture_output=True,text=True,timeout=20).stdout
        return data,(web,mobile,desktop)

    def test_three_clients_same_returned_tasks(self):
        history=self.task(1,"completed");assigned=self.task(2,"assigned");running=self.task(3,"in-progress")
        data,displays=self.render(self.a)
        self.assertEqual([r["id"] for r in data["tasks"]],[running,assigned,history])
        for display in displays:
            self.assertLess(display.index(running),display.index(assigned))
            self.assertLess(display.index(assigned),display.index(history))
            self.assertIn("In progress (1",display);self.assertIn("History (1",display)

    def test_large_history_preserves_live_rows_with_explicit_limit(self):
        for n in range(1,102):self.task(n,"completed")
        current=self.task(200,"in-progress")
        data,displays=self.render(self.a)
        self.assertTrue(data["truncated"]);self.assertEqual(len(data["tasks"]),100)
        self.assertEqual(data["tasks"][0]["id"],current)
        for display,marker in zip(displays,("Some results omitted","Limited owning projection","Limited owning operational view")):
            self.assertIn(current,display);self.assertIn(marker,display)
            self.assertNotIn(ident(101),display)

    def test_separate_selected_fixture_event_and_empty(self):
        first=self.task(1,"assigned",self.a);second=self.task(2,"assigned",self.b)
        for scope,selected,other in [(self.a,first,second),(self.b,second,first)]:
            data,displays=self.render(scope)
            self.assertEqual([r["id"] for r in data["tasks"]],[selected])
            for display in displays:self.assertIn(selected,display);self.assertNotIn(other,display)

    def test_empty_observation(self):
        data,displays=self.render(self.a)
        self.assertEqual(data["tasks"],[])
        self.assertFalse(data["truncated"])
        for display,marker in zip(displays,("No accessible tasks","No tasks returned","No tasks in this view")):
            self.assertIn(marker,display)

if __name__=="__main__":unittest.main()
