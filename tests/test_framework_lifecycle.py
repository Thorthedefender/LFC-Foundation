from threading import Event, Thread
import unittest

from lfc_foundation.config import Config
from lfc_foundation.framework import Application, CancellationToken, ComponentSpec, FrameworkError, OperationSpec, State


SCHEMA={"type":"object","properties":{"ok":{"type":"boolean"}},"required":["ok"],"additionalProperties":False}


class Clock:
    def __init__(self): self.now=0.0
    def __call__(self): return self.now


class Fake:
    def __init__(self, name, events, *, start_fail=False, stop_fail=False, dep=None):
        self.name=name
        self.events=events
        self.start_fail=start_fail
        self.stop_fail=stop_fail
        self.dep=dep
        self.running=False
        self.ok=True
    def start(self,ctx):
        self.events.append("start:"+self.name)
        if self.dep: ctx.require(self.dep)
        self.running=True
        if self.start_fail: raise RuntimeError("SYNTHETIC-SECRET")
    def stop(self,ctx):
        self.events.append("stop:"+self.name)
        if self.stop_fail: raise RuntimeError("SYNTHETIC-SECRET")
        self.running=False
    def healthy(self,ctx):
        return self.running and self.ok


def operation(deps=("first",),authorize=lambda p,v:p=="ok",handler=lambda c,v:{"ok":True}):
    return OperationSpec("demo",deps,authorize,handler,SCHEMA,SCHEMA)


class LifecycleTests(unittest.TestCase):
    def new(self, configs=Config()):
        return Application(configs)

    def test_order_and_stop(self):
        events=[]
        app=self.new()
        app.add_component(ComponentSpec("second",Fake("second",events,dep="first"),("first",)))
        app.add_component(ComponentSpec("first",Fake("first",events)))
        self.assertEqual(app.state,State.NEW)
        app.assemble();self.assertEqual(app.state,State.ASSEMBLED)
        self.assertTrue(app.start()["ready"])
        self.assertEqual(events,["start:first","start:second"])
        self.assertEqual(app.stop()["state"],"STOPPED")
        self.assertEqual(events,["start:first","start:second","stop:second","stop:first"])
        app.stop();self.assertEqual(len(events),4)

    def test_config_invalid(self):
        app=self.new(Config(profile="production"))
        with self.assertRaisesRegex(FrameworkError,"configuration"):
            app.assemble()
        self.assertEqual(app.state,State.FAILED)

    def test_duplicate_cycle_missing_and_optional_boundary(self):
        events=[]; app=self.new(); c=Fake("first",events)
        app.add_component(ComponentSpec("first",c))
        with self.assertRaises(FrameworkError): app.add_component(ComponentSpec("first",Fake("dup",events)))
        with self.assertRaises(FrameworkError): app.add_component(ComponentSpec("alias",c))
        for specs,code in [
            ([ComponentSpec("a",Fake("a",events),("missing",))],"DEPENDENCY_MISSING"),
            ([ComponentSpec("a",Fake("a",events),("b",)),ComponentSpec("b",Fake("b",events),("a",))],"DEPENDENCY_CYCLE"),
            ([ComponentSpec("a",Fake("a",events),("b",)),ComponentSpec("b",Fake("b",events),required=False)],"DEPENDENCY_OPTIONAL")
        ]:
            candidate=self.new()
            for spec in specs: candidate.add_component(spec)
            with self.assertRaises(FrameworkError) as e: candidate.assemble()
            self.assertEqual(e.exception.code,code)

    def test_failed_start_rolls_back_partial(self):
        events=[]; app=self.new()
        app.add_component(ComponentSpec("first",Fake("first",events)))
        app.add_component(ComponentSpec("second",Fake("second",events,start_fail=True),("first",)))
        with self.assertRaises(FrameworkError) as e: app.start()
        self.assertEqual(e.exception.code,"START_FAILED")
        self.assertNotIn("SYNTHETIC-SECRET",str(e.exception))
        self.assertEqual(events,["start:first","start:second","stop:second","stop:first"])
        self.assertFalse(app.health()["ready"])

    def test_unhealthy_start_prevents_dependents(self):
        events=[];base=Fake('base',events);base.ok=False;app=self.new()
        app.add_component(ComponentSpec('base',base))
        app.add_component(ComponentSpec('dependent',Fake('dependent',events),('base',)))
        with self.assertRaises(FrameworkError) as e:app.start()
        self.assertEqual(e.exception.code,'START_NOT_READY')
        self.assertEqual(events,['start:base','stop:base'])
        self.assertFalse(app.health()['ready'])

    def test_invalid_timeout(self):
        app=self.new()
        for value in (0,-1,301,float('nan'),10**400,True):
            with self.subTest(value_type=type(value).__name__):
                with self.assertRaises(FrameworkError) as e:app.start(timeout_seconds=value)
                self.assertEqual(e.exception.code,'INVALID_TIMEOUT')
        self.assertEqual(app.state,State.ASSEMBLED)

    def test_cleanup_failure_retained_and_retry(self):
        events=[]; c=Fake("first",events,stop_fail=True);app=self.new()
        app.add_component(ComponentSpec("first",c));app.start()
        self.assertEqual(app.stop()["cleanup_failures"],["first"])
        self.assertEqual(app.state,State.FAILED)
        c.stop_fail=False
        self.assertEqual(app.stop()["state"],"STOPPED")
        self.assertEqual(app.health()["cleanup_failures"],[])

    def test_optional_failure_and_health_degradation(self):
        events=[]; first=Fake("first",events); bad=Fake("optional",events,start_fail=True)
        app=self.new();app.add_component(ComponentSpec("first",first))
        app.add_component(ComponentSpec("optional",bad,required=False))
        app.add_operation(operation());app.add_operation(OperationSpec("optional.op",("optional",),lambda p,v:True,lambda c,v:v,SCHEMA,SCHEMA))
        h=app.start()
        self.assertEqual(h["state"],"DEGRADED")
        self.assertTrue(h["ready"])
        self.assertEqual(h["components"]["optional"],"start_failed")
        with self.assertRaises(FrameworkError): app.dispatch("optional.op",{"ok":True},"ok")
        first.ok=False
        self.assertFalse(app.health()["ready"])
        with self.assertRaises(FrameworkError): app.dispatch("demo",{"ok":True},"ok")
        first.ok=True
        self.assertTrue(app.health()["ready"])
        self.assertEqual(app.dispatch("demo",{"ok":True},"ok"),{"ok":True})
        app.stop()

    def test_cooperative_cancellation_and_deadline(self):
        events=[]; token=CancellationToken();token.cancel()
        app=self.new();app.add_component(ComponentSpec("first",Fake("first",events)))
        with self.assertRaises(FrameworkError) as e: app.start(cancellation=token)
        self.assertEqual(e.exception.code,"CANCELLED"); self.assertFalse(app.health()["ready"])
        clock=Clock()
        class Delayed(Fake):
            def start(self,ctx):
                super().start(ctx);clock.now+=2
        app=Application(Config(),clock=clock);app.add_component(ComponentSpec("first",Delayed("first",events)))
        with self.assertRaises(FrameworkError) as e: app.start(timeout_seconds=1)
        self.assertEqual(e.exception.code,"DEADLINE_EXCEEDED")
        self.assertIn("stop:first",events)

    def test_operation_schema_authorization_and_dependency_access(self):
        events=[];calls=[];app=self.new()
        app.add_component(ComponentSpec("first",Fake("first",events)))
        app.add_component(ComponentSpec("other",Fake("other",events)))
        def handler(ctx,v):
            calls.append("called")
            with self.assertRaises(FrameworkError):ctx.require("other")
            self.assertIsNotNone(ctx.require("first"))
            return {"ok":True}
        app.add_operation(operation(handler=handler))
        with self.assertRaises(FrameworkError): app.add_operation(operation())
        app.start()
        for principal,payload,code in [("no",{"ok":True},"ACCESS_DENIED"),("ok",{"ok":"yes"},"PAYLOAD_INVALID")]:
            with self.assertRaises(FrameworkError) as e:app.dispatch("demo",payload,principal)
            self.assertEqual(e.exception.code,code)
        self.assertEqual(calls,[])
        self.assertEqual(app.dispatch("demo",{"ok":True},"ok"),{"ok":True})
        self.assertEqual(calls,["called"])
        app.stop()

    def test_handler_failure_or_invalid_response_unknown(self):
        for handler in (lambda c,v:{"bad":True},lambda c,v: (_ for _ in ()).throw(RuntimeError("secret"))):
            app=self.new();app.add_component(ComponentSpec("first",Fake("first",[])));app.add_operation(operation(handler=handler))
            app.start()
            with self.assertRaises(FrameworkError) as e:app.dispatch("demo",{"ok":True},"ok")
            self.assertEqual(e.exception.code,"OUTCOME_UNKNOWN")
            self.assertNotIn("secret",str(e.exception))
            app.stop()

    def test_no_concurrent_dispatch_or_stop_claim(self):
        started,release=Event(),Event()
        app=self.new();app.add_component(ComponentSpec("first",Fake("first",[])))
        def handler(ctx,v):
            started.set();release.wait(2);ctx.checkpoint();return v
        app.add_operation(operation(handler=handler));app.start()
        results=[]
        thread=Thread(target=lambda:results.append(app.dispatch("demo",{"ok":True},"ok")))
        thread.start()
        try:
            self.assertTrue(started.wait(1))
            with self.assertRaises(FrameworkError) as e:app.stop()
            self.assertEqual(e.exception.code,"BUSY")
        finally:
            release.set();thread.join(3)
        self.assertEqual(results,[{"ok":True}]);self.assertEqual(app.stop()["state"],"STOPPED")

    def test_deadline_overrun_cleanup_reported(self):
        clock=Clock()
        class SlowStop(Fake):
            def stop(self,ctx): super().stop(ctx);clock.now+=2
        app=Application(Config(),clock=clock)
        app.add_component(ComponentSpec("first",SlowStop("first",[])))
        app.start()
        result=app.stop(timeout_seconds=1)
        self.assertEqual(result["state"],"STOPPED")
        self.assertTrue(result["cleanup_deadline_exceeded"])
