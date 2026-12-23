"""Literal-loopback TEST profile dashboard access/review isolation."""
from pathlib import Path
from types import SimpleNamespace
from threading import Thread
from urllib.parse import urlencode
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
    def watcher_status(self):
        return {"process_state":self.watcher,"boot_enabled":True}
    def watcher_control(self,operation):
        if operation=="start" and self.blocked:raise ReleaseError("Blocked")
        self.calls.append(("watcher",operation))
        self.watcher="active" if operation=="start" else "inactive"
        return {"process_state":self.watcher}
    def stores(self):
        return {"status":"verified-committed-generation","current_sequence":9,"selected_migrated_generation":False}
    def reports(self):
        return [{"occurred_at_utc":"2026-12-23T18:00:00Z","code":"UPDATE_ROLLBACK_VERIFIED","recovery":"known-good-restored"}]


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
    def test_failed_review_has_no_submit(self):
        self.login();self.controller.denied=True;self.post("review")
        page=self.call()[1];self.assertNotIn("private internal",page);self.assertNotIn("Queue this check",page)

if __name__=="__main__":unittest.main()
