"""Pure presentation fixtures: no network, sign-in, control or credentials."""
from pathlib import Path
from types import SimpleNamespace
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT/"scripts"),str(ROOT/"scripts/operator"),str(ROOT/"src")]
from profile_dashboard import render, DashboardHandler

class Controller:
    profile = SimpleNamespace(ci_policy=None)
    def __init__(self, clock=None):
        self.clock = clock
    def status(self):
        if self.clock is not None:
            self.clock[0] += 7
        return None
    def watcher_status(self):
        return None

class ViewTimeTest(unittest.TestCase):
    def page(self, deadline, now):
        return render(Controller(), "fixture", view_deadline=deadline,
                      view_clock=lambda:now).decode()
    def test_fresh_snapshot(self):
        page=self.page(1000,100)
        self.assertIn("15m 00s remaining at render time",page)
        self.assertIn("Refresh the page",page)
        self.assertIn("does not renew",page)
    def test_fraction_is_not_rounded_up(self):
        self.assertIn("less than 1s remaining at render time",self.page(1000,999.8))
    def test_expired_boundary_and_after(self):
        for n in (1000,1001):
            with self.subTest(n=n):
                page=self.page(1000,n)
                self.assertIn("Browser view expired",page)
                self.assertIn("fresh local console",page)
                self.assertNotIn("remaining at render time",page)
    def test_missing_and_invalid(self):
        for d,n in ((None,100),(float("nan"),100),(1000,float("inf")),(2000,100)):
            with self.subTest(d=d,n=n):
                self.assertIn("Browser view time unavailable",self.page(d,n))
    def test_slow_observation_sampled_after_render_work(self):
        now=[100.]
        page=render(Controller(now),"fixture",view_deadline=1000,view_clock=lambda:now[0]).decode()
        self.assertIn("14m 53s remaining at render time",page)
    def test_existing_get_projection_uses_observed_deadline(self):
        # A presentation-only fixture of the already accepted read path;
        # no HTTP listener, session creation, actual cookie or controller action.
        clock=[100.]
        replies=[]
        handler=SimpleNamespace(path="/",_local=lambda:True,_cookie=lambda:None,
                                _reply=lambda *args:replies.append(args))
        handler.server=SimpleNamespace(controller=Controller(clock),clock=lambda:clock[0],
             access=SimpleNamespace(active=lambda unused:True,csrf="fixture",deadline=1000),
             lab_result=None,message="",active_review=lambda:None,
             active_recovery_review=lambda:None,active_lab_review=lambda:None)
        DashboardHandler.do_GET(handler)
        self.assertEqual(replies[0][0],200)
        self.assertIn("14m 53s remaining at render time",replies[0][1].decode())
        self.assertEqual(handler.server.access.deadline,1000)
    def test_view_and_watcher_are_separate(self):
        page=self.page(1000,990)
        self.assertIn("Closing this dashboard never stops the watcher",page)
        self.assertIn("does not renew",page)
        self.assertIn("fresh local console",page)
        self.assertNotIn("11000",page)

if __name__=="__main__":
    unittest.main()
