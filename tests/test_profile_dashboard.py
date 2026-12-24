"""Literal-loopback TEST profile dashboard access/review isolation."""
from pathlib import Path
from types import SimpleNamespace
from threading import Thread
from urllib.parse import urlencode
from unittest.mock import patch
import http.client,re,sys,unittest
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/"scripts"),str(ROOT/"scripts/operator"),str(ROOT/"src")]
from profile_dashboard import Dashboard
from lfc_foundation.ecosystem.manifest import ReleaseError


class Controller:
    def __init__(self):
        self.profile=SimpleNamespace(ci_policy="private path never rendered")
        self.calls=[]
        self.current="1"*64
        self.denied=False
        self.blocked=False
        self.watcher="inactive"
        self.recovery_plan_path=None
        self.continuity="3"*64
        self.report_state="available"
        self.store_generation="1"*64
        self.store_migrated=False
        self.store_recovery=False
        self.store_pending=False
        self.inventory={"staff":{"owner":"LFC-Staff-System","integrity":"verified","snapshot_bytes":4096,"applied_migrations":19,"latest_migration":19},
                        "reg":{"owner":"LFC-Reg-System","integrity":"verified","snapshot_bytes":8192,"applied_migrations":14,"latest_migration":14},
                        "website":{"owner":"LFC-Website","integrity":"verified","snapshot_bytes":4096,"applied_migrations":4,"latest_migration":4}}
    def status(self):
        return {"observed_at":1760000000,"journal":{"current":{"sequence":9,"components":{"staff-service":"0.1.0-dev.33"}},"blocked":self.blocked,"pending":None,"journal_result":"manual-recovery-required" if self.blocked else "activated","highwater":9},"wake_history":[]}
    def plan(self):
        self.calls.append("review")
        if self.denied:raise ReleaseError("private internal details")
        return {"manifest_sha256":self.current,"sequence":9,"release_id":"fixture"}
    def request(self,expected):
        if expected!=self.current:raise ReleaseError("private stale details")
        self.calls.append(("queue",expected))
        return {"status":"queued"}
    def recovery_available(self):
        return not self.denied
    def recovery_preview(self):
        if self.denied:raise ReleaseError("private diagnostic")
        self.calls.append("recovery-preview")
        return {"current":self.current,"target":"4"*64,"continuity":self.continuity}
    def recovery_stage(self,review):
        if self.denied or review["current"]!=self.current or review["continuity"]!=self.continuity:
            raise ReleaseError("private stale copy")
        self.calls.append(("recovery-stage",review["continuity"]))
        return "5"*64
    def watcher_status(self):
        return {"process_state":self.watcher,"boot_enabled":True}
    def watcher_control(self,operation):
        if operation=="start" and self.blocked:raise ReleaseError("Blocked")
        self.calls.append(("watcher",operation))
        self.watcher="active" if operation=="start" else "inactive"
        return {"process_state":self.watcher}
    def stores(self):
        return {"schema_version":1,"profile":"test","status":"verified-committed-generation","current_sequence":9,
                "selected_migrated_generation":self.store_migrated,"selected_recovery_generation":self.store_recovery,
                "current_manifest_sha256":self.current,"generation_anchor_manifest_sha256":self.store_generation,
                "pending_recovery":self.store_pending,"read_only":True,"live_health_checked":False,"activation_authorized":False,
                "store_inventory_schema_version":1,"stores":self.inventory}
    def reports(self):
        return {"status":self.report_state,"observed_at":1760000000,"rows":[
            {"occurred_at_utc":"2026-12-23T18:00:00Z","code":"UPDATE_ROLLBACK_VERIFIED",
             "recovery":"known-good-restored","release_sequence":4}] if self.report_state=="available" else []}


class DashboardTests(unittest.TestCase):
    def setUp(self):
        self.time=100
        self.controller=Controller();self.server=Dashboard(self.controller,clock=lambda:self.time)
        self.thread=Thread(target=self.server.serve_forever,daemon=True);self.thread.start()
        self.cookie=None
    def tearDown(self):
        self.server.shutdown();self.server.server_close();self.thread.join(3)
    def call(self,path="/",form=None,headers=None):
        h=dict(headers or {})
        if self.cookie:h.setdefault("Cookie",self.cookie)
        if form is not None:
            h.setdefault("Content-Type","application/x-www-form-urlencoded")
            h.setdefault("Origin",self.server.origin)
        c=http.client.HTTPConnection("127.0.0.1",self.server.server_port,timeout=4)
        try:
            c.request("GET" if form is None else "POST",path,None if form is None else urlencode(form),h)
            r=c.getresponse();return r.status,r.read().decode(),dict(r.getheaders())
        finally:c.close()
    def login(self):
        status,_,h=self.call("/signin",{"code":self.server.access.code})
        self.assertEqual(status,303);self.cookie=h["Set-Cookie"].split(";",1)[0]
        self.assertIn("HttpOnly",h["Set-Cookie"])
    def post(self,action,csrf=None,**extra):
        return self.call("/action",{"action":action,"csrf":csrf or self.server.access.csrf,**extra})
    def test_gates_and_two_step_queue(self):
        self.assertEqual(self.call("/stores")[0],403)
        self.assertEqual(self.call(headers={"Host":"evil.invalid"})[0],403)
        self.assertEqual(self.call("/signin",{"code":self.server.access.code},{"Origin":"http://evil.invalid"})[0],403)
        self.assertEqual(self.call("/signin",{"code":self.server.access.code},{"Origin":"null"})[0],403)
        self.assertNotIn("Current sequence",self.call()[1]);self.login()
        status,page,h=self.call();self.assertEqual(status,200);self.assertIn("Current sequence",page)
        self.assertIn("no-store",h["Cache-Control"]);self.assertEqual(h["Referrer-Policy"],"same-origin");self.assertIn("live service health is not claimed",page)
        self.assertNotIn("private path",page);self.assertIn("UPDATE_ROLLBACK_VERIFIED",self.call("/reports")[1])
        self.assertIn("verified-committed-generation",self.call("/stores")[1])
        csrf=self.server.access.csrf
        self.assertEqual(self.post("confirm")[0],303);self.assertFalse(self.controller.calls)
        self.assertEqual(self.post("review",csrf)[0],403)
        self.assertEqual(self.post("review")[0],303)
        self.assertIn(self.controller.current,self.call()[1]);self.assertEqual(self.controller.calls,["review"])
        self.assertEqual(self.post("confirm",manifest="x")[0],403)
        self.assertEqual(self.post("confirm")[0],303)
        self.assertEqual(self.controller.calls,["review",("queue","1"*64)])
        self.assertNotIn("Queue this check",self.call()[1])
        self.assertEqual(self.post("confirm")[0],303)
        self.assertEqual(len(self.controller.calls),2)
        self.assertEqual(self.post("production")[0],400)
        self.assertEqual(self.call("/owner")[0],404)
    def test_review_expiry_change_and_signout(self):
        self.login();self.post("review");self.time+=30;self.post("confirm")
        self.assertEqual(self.controller.calls,["review"])
        self.post("review");self.controller.current="2"*64;self.post("confirm")
        self.assertEqual(self.controller.calls,["review","review"])
        self.assertIn("not confirmed",self.call()[1]);self.assertNotIn("private stale",self.call()[1])
        self.post("review");self.post("cancel");self.post("confirm")
        self.assertEqual(self.controller.calls,["review","review","review"])
        self.post("review");self.post("signout")
        self.assertEqual(self.call("/reports")[0],403)
        self.assertNotIn(self.controller.current,self.call()[1])
    def test_policy_and_blocked_status_disable_review_ui(self):
        self.login();self.controller.profile.ci_policy=None
        self.assertNotIn("Review an early update check",self.call()[1])
        self.controller.profile.ci_policy="configured";self.controller.blocked=True
        page=self.call()[1];self.assertNotIn("Review an early update check",page);self.assertIn("Manual recovery required",page)
    def test_watcher_controls_are_explicit_local_actions(self):
        self.login();page=self.call()[1];self.assertIn("Start approved-CI watcher",page)
        self.assertNotIn("Stop watcher",page);self.assertEqual(self.controller.calls,[])
        csrf=self.server.access.csrf
        self.assertEqual(self.post("start-watcher",csrf)[0],303)
        self.assertEqual(self.post("start-watcher",csrf)[0],403)
        self.assertIn("Stop watcher",self.call()[1]);self.assertEqual(self.controller.calls,[("watcher","start")])
        self.assertEqual(self.post("stop-watcher")[0],303)
        self.assertIn("Start approved-CI watcher",self.call()[1]);self.assertEqual(self.controller.calls,[("watcher","start"),("watcher","stop")])
        self.post("signout");self.assertEqual(len(self.controller.calls),2)
    def test_recovery_review_requires_auth_exact_action_and_fresh_confirmation(self):
        self.controller.recovery_plan_path="private plan path"
        self.assertNotIn("Review recovery update",self.call()[1])
        self.assertEqual(self.post("recovery-review")[0],403)
        self.login()
        self.assertIn("Review recovery update",self.call()[1])
        self.assertEqual(self.call("/action",{"action":"recovery-review","csrf":self.server.access.csrf},{"Origin":"http://evil.invalid"})[0],403)
        self.assertEqual(self.post("recovery-review",csrf="wrong")[0],403)
        self.post("recovery-confirm")
        self.assertFalse(self.controller.calls)
        self.post("recovery-review")
        page=self.call()[1]
        self.assertIn("Stage reviewed TEST recovery",page)
        self.assertIn(self.controller.continuity,page)
        self.assertNotIn("private plan path",page)
        self.assertEqual(self.post("recovery-confirm",target="x")[0],403)
        csrf=self.server.access.csrf
        self.post("recovery-confirm",csrf)
        self.assertEqual(self.post("recovery-confirm",csrf)[0],403)
        self.assertIn("5"*64,self.call()[1])
        self.assertIn("No activation",self.call()[1])
        self.post("recovery-confirm")
        self.assertEqual(self.controller.calls,["recovery-preview",("recovery-stage","3"*64)])

    def test_recovery_review_expiry_stale_cancel_and_other_operations(self):
        self.controller.recovery_plan_path="reviewed"
        self.login()
        self.post("recovery-review");self.time+=120;self.post("recovery-confirm")
        self.assertEqual(self.controller.calls,["recovery-preview"])
        self.post("recovery-review");self.controller.continuity="6"*64;self.post("recovery-confirm")
        self.assertIn("not confirmed",self.call()[1]);self.assertNotIn("private stale",self.call()[1])
        for action in ("cancel","refresh","review","start-watcher"):
            self.post("recovery-review");self.post(action);self.post("recovery-confirm")
        self.assertFalse(any(isinstance(c,tuple) and c[0]=="recovery-stage" for c in self.controller.calls))
        self.post("recovery-review");self.post("signout")
        self.assertEqual(self.post("recovery-confirm")[0],403)
        self.assertNotIn("Stage reviewed TEST recovery",self.call()[1])
    def test_recovery_confirmation_needs_time_to_observe_stage(self):
        self.controller.recovery_plan_path="reviewed"
        self.login();self.time+=600
        self.post("recovery-review");self.post("recovery-confirm")
        self.assertEqual(self.controller.calls,["recovery-preview"])
        self.assertIn("Too little local session time",self.call()[1])

    def test_store_generation_identity_is_distinct_readonly_and_denies_invalid(self):
        self.login()
        page=self.call("/stores")[1]
        self.assertIn("Current release is the database generation anchor",page)
        self.controller.store_generation="2"*64
        self.controller.store_migrated=True
        self.controller.store_recovery=True
        page=self.call("/stores")[1]
        self.assertIn("Existing verified database generation retained",page)
        self.assertIn("Reviewed recovery generation",page)
        self.assertIn("Current release sequence 9",page)
        self.assertIn("Current software release SHA-256",page)
        self.assertIn("Database generation anchor SHA-256",page)
        self.assertIn(self.controller.current,page)
        self.assertIn(self.controller.store_generation,page)
        self.assertIn("no live health, database change, or migration",page)
        self.controller.store_pending=True
        self.assertIn("An update is pending",self.call("/stores")[1])
        self.controller.store_generation="<script>bad-path</script>"
        page=self.call("/stores")[1]
        self.assertIn("Store evidence unavailable",page)
        self.assertNotIn("bad-path",page)
        self.assertNotIn("Existing verified database generation retained",page)
        self.assertEqual(self.controller.calls,[])

    def test_store_inventory_fixed_owners_and_invalid_denial(self):
        self.login()
        page=self.call("/stores")[1]
        self.assertIn("Verified owning databases",page)
        for name in ("LFC-Staff-System","LFC-Reg-System","LFC-Website"):self.assertIn(name,page)
        self.assertIn("Latest migration 19",page)
        self.assertIn("8,192 bytes",page)
        self.controller.inventory["staff"]["owner"]="private path"
        page=self.call("/stores")[1]
        self.assertIn("Per-store inventory unavailable",page)
        self.assertNotIn("private path",page)
        self.assertNotIn("Verified owning databases",page)
        self.assertEqual(self.controller.calls,[])

    def test_report_state_and_sequence_are_explicit(self):
        self.login()
        self.assertIn("sequence 4",self.call("/reports")[1])
        self.controller.report_state="busy"
        self.assertIn("Report writer is busy",self.call("/reports")[1])
        self.controller.report_state="unavailable"
        self.assertIn("snapshot unavailable",self.call("/reports")[1])

    def test_lab_dashboard_launch_parameters(self):
        import benchctl,profile_dashboard
        profile=SimpleNamespace(host_platform="linux-x86_64-cpython312")
        args=["--profile","/tmp/private-profile","dashboard","--database-lab-workspace","/tmp/private-labs",
              "--expected-lab-profile-sha256","1"*64,"--expected-lab-host-binding-sha256","2"*64,
              "--database-lab-key","/tmp/private-key","--expected-lab-key-sha256","3"*64]
        with patch.object(benchctl,"load_profile",return_value=profile),patch.object(benchctl,"probe",return_value={"candidate_host_platform":profile.host_platform}),patch.object(benchctl.sys.stdin,"isatty",return_value=True),patch.object(benchctl.sys.stdout,"isatty",return_value=True),patch.object(profile_dashboard,"run_dashboard",return_value=0) as launch:
            self.assertEqual(benchctl.main(args),0)
            launch.assert_called_once_with(Path("/tmp/private-profile"),profile,recovery_plan_path=None,recovery_plan_sha=None,
                lab_workspace=Path("/tmp/private-labs"),lab_profile_sha="1"*64,lab_host_sha="2"*64,lab_key_path=Path("/tmp/private-key"),lab_key_sha="3"*64,lab_plan_path=None,lab_plan_sha=None)
            launch.reset_mock()
            self.assertEqual(benchctl.main(["--profile","/tmp/private-profile","dashboard","--database-lab-review-plan","/tmp/plan.json","--expected-lab-review-plan-sha256","4"*64]),0)
            launch.assert_called_once_with(Path("/tmp/private-profile"),profile,recovery_plan_path=None,recovery_plan_sha=None,
                lab_workspace=None,lab_profile_sha=None,lab_host_sha=None,lab_key_path=None,lab_key_sha=None,lab_plan_path=Path("/tmp/plan.json"),lab_plan_sha="4"*64)


    def test_lab_feature_explicit_review_and_no_stale_rows(self):
        self.login();self.assertNotIn("Independent TEST database lab",self.call()[1]);self.assertEqual(self.post("lab-review")[0],400)
        c=self.controller;c.lab_panel=SimpleNamespace(key_path=Path("/private/test.key"));c.lab_meta={"lab":"lab-test-only","receipt_sha256":"8"*64,"stores":{"staff":{"owner":"LFC-Staff-System","applied_migrations":19,"snapshot_bytes":4096}}}
        create={"kind":"create","manifest":c.current,"plan_sha256":"9"*64,"sequence":9,"stores":{"staff":{"service_version":"0.1.0-dev.38","expected_migration":19}}}
        c.lab_preview=lambda:create
        def create_lab(review):
            self.assertEqual(review,create);c.calls.append("lab-create");return c.lab_meta
        c.lab_create=create_lab;c.lab_inspect=lambda:c.lab_meta
        recovery={"kind":"backup-restore","lab":c.lab_meta["lab"],"receipt_sha256":c.lab_meta["receipt_sha256"],"stores":c.lab_meta["stores"]}
        c.lab_recovery_preview=lambda:recovery
        def recover(review):
            self.assertEqual(review,recovery);c.calls.append("lab-recovery");return {"proof":"proof-test"}
        c.lab_recovery=recover
        self.assertIn("Review new empty databases",self.call()[1]);self.assertNotIn("/private/test.key",self.call()[1])
        self.post("lab-confirm");self.assertNotIn("lab-create",c.calls)
        self.post("lab-review");self.assertIn("Create new empty TEST lab",self.call()[1]);self.assertIn("9"*64,self.call()[1])
        self.post("lab-recovery-confirm");self.assertNotIn("lab-create",c.calls)
        self.post("lab-review");self.post("lab-confirm");self.assertEqual(c.calls.count("lab-create"),1);self.assertIn("lab-test-only",self.call()[1])
        self.post("lab-confirm");self.assertEqual(c.calls.count("lab-create"),1)
        self.post("lab-recovery-review");self.assertIn("Verify encrypted backup",self.call()[1]);self.post("lab-recovery-confirm");self.assertEqual(c.calls.count("lab-recovery"),1)
        self.post("lab-recovery-confirm");self.assertEqual(c.calls.count("lab-recovery"),1)
        c.lab_meta=None;self.assertNotIn("lab-test-only",self.call()[1]);self.assertIn("Action unavailable or denied",self.call()[1])

    def test_failed_review_has_no_submit(self):
        self.login();self.controller.denied=True;self.post("review")
        page=self.call()[1];self.assertNotIn("private internal",page);self.assertNotIn("Queue this check",page)

if __name__=="__main__":unittest.main()
