"""Only allowlisted readiness phases and verified public release projections."""
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase
from unittest.mock import patch
from uuid import uuid4
from subprocess import TimeoutExpired, CalledProcessError
import sys

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/"scripts"))
from bench_update.connected_runtime import ConnectedBenchRuntime
from bench_update.reports import BenchReportLog,record_safely,validate_report
from lfc_foundation.ecosystem.engine import TestHostRuntime
from lfc_foundation.ecosystem.manifest import LANES,ReleaseError

HOST="linux-x86_64-cpython312"

class Fake(TestHostRuntime):
    def __init__(self):
        self.active=False
        self.ready=True
        self.contiguous=True
        self.denied=None
        self.last_readiness_failure=None
    def activate(self,release):
        if self.denied:
            self.last_readiness_failure=self.denied
            raise RuntimeError("private raw trace not a report")
        self.active=True
    def stop(self):self.active=False
    def health(self,release):return self.active and self.ready if release is not None else not self.active
    def continuity(self,expected):return self.contiguous
    def prepare(self,current):return "a"*64

class Phases(TestCase):
    def test_phase_report_is_redacted_and_does_not_change_gate(self):
        with TemporaryDirectory() as d:
            log=BenchReportLog(Path(d)/"reports")
            projection={"sequence":1,"release_id":str(uuid4()),"components":{lane:"0.1.0-dev.61" for lane in LANES}}
            diagnostic=Fake()
            rt=ConnectedBenchRuntime(diagnostic,b"x"*32,HOST,
                report_failure=lambda phase,details:record_safely(log.root,"connected-readiness",HOST,phase,details))
            with patch.object(rt,"_verified_arguments",return_value=("a"*64,(),projection)):
                with patch("bench_update.connected_runtime.run",side_effect=TimeoutExpired("private args",1)):
                    with self.assertRaises(ReleaseError):rt.activate("unused")
                with patch("bench_update.connected_runtime.run",side_effect=CalledProcessError(1,"private key")):
                    with self.assertRaises(ReleaseError):rt.activate("unused")
                with patch("bench_update.connected_runtime.run",return_value=None):
                    diagnostic.denied="staff-service-doctor-denied"
                    with self.assertRaises(ReleaseError):rt.activate("unused")
                    diagnostic.denied="untrusted private string"
                    with self.assertRaises(ReleaseError):rt.activate("unused")
                    diagnostic.denied=None
                    rt.activate("unused")
                    diagnostic.contiguous=False
                    self.assertFalse(rt.continuity("a"*64))
                    diagnostic.ready=False
                    diagnostic.last_readiness_failure="owner-service-endpoint-denied"
                    self.assertFalse(rt.health("unused"))
            records=[row[3] for row in log._records()]
            self.assertEqual([r["result"] for r in records],["account-probe-timeout","account-probe-denied","staff-service-doctor-denied","diagnostic-activation-denied","continuity-denied","owner-service-endpoint-denied"])
            self.assertTrue(all(r["release"]==projection and r["recovery"]=="gate-denied" for r in records))
            for path in log.root.glob("*.json"):
                self.assertNotIn(b"private",path.read_bytes())
            self.assertFalse(record_safely(log.root,"connected-readiness",HOST,"raw private string",projection))
            with self.assertRaises(ValueError):validate_report({**records[0],"trace":"Bearer private"})

    def test_reporter_exception_cannot_override_denial_or_success(self):
        d=Fake()
        rt=ConnectedBenchRuntime(d,b"x"*32,HOST,report_failure=lambda *a:(_ for _ in ()).throw(OSError("unavailable")))
        with patch.object(rt,"_verified_arguments",return_value=("a"*64,(),None)):
            with patch("bench_update.connected_runtime.run",side_effect=CalledProcessError(1,"private")):
                with self.assertRaises(ReleaseError):rt.activate("unused")
            with patch("bench_update.connected_runtime.run",return_value=None):
                rt.activate("unused")
                self.assertTrue(rt.health("unused"))
