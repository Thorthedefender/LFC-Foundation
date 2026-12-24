"""Narrow one-shot rehearsal adapter guards; actual signed witness is separate."""
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
from unittest import TestCase, mock

from lfc_foundation.ecosystem.engine import TestHostRuntime
from lfc_foundation.ecosystem.manifest import ReleaseError
import sys
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"scripts"))
from bench_update import rollback_rehearsal as rehearsal


class ProbeRuntime(TestHostRuntime):
    def __init__(self, healthy=True):
        self.healthy=healthy
        self.calls=[]
    def prepare(self,current):self.calls.append(("prepare",current));return "0"*64
    def activate(self,release):self.calls.append(("activate",release))
    def health(self,release):self.calls.append(("health",release));return self.healthy
    def continuity(self,expected):self.calls.append(("continuity",expected));return True
    def stop(self):self.calls.append(("stop",None))


class RollbackRehearsalTests(TestCase):
    def test_missing_or_consumed_plan_is_transparent(self):
        with TemporaryDirectory() as td:
            root=Path(td);release=root/"release"
            for consumed in (False,True):
                if consumed:
                    (root/rehearsal.PLAN).write_text("test")
                    (root/rehearsal.CONSUMED).write_text("test")
                runtime=ProbeRuntime();adapter=rehearsal.RehearsalRuntime(runtime,None,root)
                with mock.patch.object(rehearsal,"_digest",return_value="a"*64),mock.patch.object(rehearsal,"consume") as use:
                    self.assertEqual(adapter.prepare(release),"0"*64)
                    adapter.activate(release)
                    self.assertTrue(adapter.health(release));self.assertTrue(adapter.continuity("0"*64))
                    adapter.stop()
                    use.assert_not_called()
                self.assertEqual(runtime.calls,[("prepare",release),("activate",release),("health",release),("continuity","0"*64),("stop",None)])

    def test_fault_requires_real_health_and_previous(self):
        with TemporaryDirectory() as td:
            root=Path(td);release=root/"release"
            (root/rehearsal.PLAN).write_text("test")
            runtime=ProbeRuntime(False);adapter=rehearsal.RehearsalRuntime(runtime,None,root)
            with mock.patch.object(rehearsal,"_digest",return_value="a"*64),mock.patch.object(rehearsal,"consume") as use:
                adapter.prepare(release);adapter.activate(release);use.assert_not_called()
                runtime.healthy=True;adapter.prepare(None);adapter.activate(release);use.assert_not_called()
                adapter.prepare(release);use.return_value=True
                with self.assertRaises(ReleaseError):adapter.activate(release)
                use.assert_called_once_with(None,root,release,"a"*64)

    def test_mismatched_or_expired_plan_never_reads_pending(self):
        with TemporaryDirectory() as td:
            root=Path(td);(root/rehearsal.PLAN).write_text("test")
            cache=SimpleNamespace(root=root,key=b"x"*32,host="linux-x86_64-cpython312",clock=lambda:100)
            valid={"previous_manifest_sha256":"a"*64,"candidate_manifest_sha256":"b"*64,
                   "armed_at":1,"expires_at":200}
            for change in ({"armed_at":101},{"expires_at":99},{"previous_manifest_sha256":"c"*64},{"candidate_manifest_sha256":"d"*64}):
                row={**valid,**change}
                with mock.patch.object(rehearsal,"_binding"),mock.patch.object(rehearsal,"_read",return_value=(row,b"raw")),mock.patch.object(rehearsal,"_digest",return_value="b"*64),mock.patch.object(rehearsal,"_ExistingJournal") as journal:
                    self.assertFalse(rehearsal.consume(cache,root,root/"release","a"*64))
                    journal.assert_not_called()
            with mock.patch.object(rehearsal,"_binding",side_effect=ReleaseError("invalid")):
                self.assertFalse(rehearsal.consume(cache,root,root/"release","a"*64))
            self.assertFalse((root/rehearsal.CONSUMED).exists())
