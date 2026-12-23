"""TEST watcher service unit and exact installed identity gates; no real manager mutation."""
from dataclasses import replace
from hashlib import sha256
from pathlib import Path
from subprocess import CompletedProcess
from tempfile import TemporaryDirectory
from types import SimpleNamespace
from unittest.mock import patch
import os,sys,unittest

ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/"src"),str(ROOT/"scripts"),str(ROOT/"scripts/operator")]
from profile_service import ServicePlan,UserService,plan,export
from lfc_foundation.ecosystem.manifest import ReleaseError


class Fixture:
    def __init__(self,path):
        self.path=path
        self.calls=[]
        self.state="inactive"
        self.values={"LoadState":"loaded","FragmentPath":str(path),"DropInPaths":"",
                     "NeedDaemonReload":"no","UnitFileState":"enabled","ActiveState":self.state}
    def __call__(self,args,**kwargs):
        self.calls.append(list(args))
        assert args[:3]==["/usr/bin/systemctl","--user","--no-pager"]
        assert kwargs["capture_output"] and kwargs["check"] is False
        if args[3]=="show":
            self.values["ActiveState"]=self.state
            return CompletedProcess(args,0,"\n".join(k+"="+v for k,v in self.values.items()).encode()+b"\n",b"")
        if args[3] in ("start","stop"):
            assert args[4]=="--no-block"
            self.state="active" if args[3]=="start" else "inactive"
            return CompletedProcess(args,0,b"",b"")
        raise AssertionError("Unexpected command")


class ServiceTests(unittest.TestCase):
    def setUp(self):
        self.tmp=TemporaryDirectory();self.root=Path(self.tmp.name)
        self.user=self.root/".config/systemd/user";self.user.mkdir(parents=True,mode=0o700)
        self.plan=ServicePlan("lfc-test-bench-"+"1"*24+".service","2"*64,b"[Unit]\nDescription=TEST fixture\n")
        self.path=self.user/self.plan.name
        self.path.write_bytes(self.plan.unit);self.path.chmod(0o600)
        self.runner=Fixture(self.path)
        self.client=UserService(self.plan,runner=self.runner,home=self.root)
    def tearDown(self):self.tmp.cleanup()
    def test_exact_status_start_stop(self):
        self.assertEqual(self.client.status(),{"status":"reviewed-user-service","process_state":"inactive","enabled":True,"boot_enabled":True,"live_health_verified":False})
        self.assertEqual(self.client.control("start")["process_state"],"active")
        self.assertEqual(self.client.control("start")["process_state"],"active")
        self.assertEqual(len([a for a in self.runner.calls if a[3]=="start"]),1)
        self.assertEqual(self.client.control("stop")["process_state"],"inactive")
        self.assertEqual(self.client.control("stop")["process_state"],"inactive")
        self.assertEqual(len([a for a in self.runner.calls if a[3]=="stop"]),1)
        with self.assertRaises(ReleaseError):self.client.control("restart")
    def test_tamper_no_manager_mutation(self):
        self.path.write_bytes(b"changed")
        with self.assertRaises(ReleaseError):self.client.control("start")
        self.assertEqual(self.runner.calls,[])
        self.path.write_bytes(self.plan.unit);self.path.chmod(0o644)
        with self.assertRaises(ReleaseError):self.client.control("stop")
        self.assertEqual(self.runner.calls,[])
        self.path.chmod(0o600)
        for key,value in (("DropInPaths","/tmp/override.conf"),("NeedDaemonReload","yes"),("FragmentPath","/tmp/other.service"),
                          ("LoadState","masked"),("UnitFileState","masked")):
            old=self.runner.values[key];self.runner.values[key]=value
            with self.assertRaises(ReleaseError):self.client.control("start")
            self.runner.values[key]=old
        self.assertTrue(all(a[3]=="show" for a in self.runner.calls))
    def test_transition_and_missing_deny(self):
        self.runner.state="activating"
        with self.assertRaises(ReleaseError):self.client.control("stop")
        self.path.unlink()
        with self.assertRaises(ReleaseError):self.client.status()
        self.assertTrue(all(a[3]=="show" for a in self.runner.calls))
    def test_export_no_overwrite(self):
        dest=self.root/"output";dest.mkdir(mode=0o700)
        path=export(self.plan,dest)
        self.assertEqual(path.read_bytes(),self.plan.unit)
        self.assertEqual(path.stat().st_mode&0o777,0o600)
        with self.assertRaises(FileExistsError):export(self.plan,dest)
    def test_plan_pins_profile_no_restart_or_shell(self):
        p=self.root/"profile with spaces.json";p.write_bytes(b"test");p.chmod(0o600)
        fake=SimpleNamespace(ci_policy=Path("policy"))
        with patch("profile_service.profile_digest",return_value="3"*64),patch("profile_service.load_profile",return_value=fake),patch("profile_service.existing_host") as existing:
            r=plan(p,fake)
            existing.assert_called_once_with(fake)
        text=r.unit.decode()
        self.assertEqual(r.profile_sha256,"3"*64)
        self.assertIn('--profile "'+str(p)+'" watch --expected-profile-sha256 '+"3"*64,text)
        self.assertIn("Restart=no",text);self.assertIn("KillSignal=SIGINT",text)
        self.assertIn("WantedBy=default.target",text)
        self.assertNotIn("/bin/sh",text);self.assertNotIn("ExecStartPre",text)
        bad=self.root/"bad%value.json";bad.write_text("test")
        with self.assertRaises(ReleaseError):plan(bad,fake)
        with patch("profile_service.profile_digest",return_value="3"*64),patch("profile_service.load_profile",return_value=SimpleNamespace(ci_policy=None)):
            with self.assertRaises(ReleaseError):plan(p,SimpleNamespace(ci_policy=None))

if __name__=="__main__":unittest.main()
