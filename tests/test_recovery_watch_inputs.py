"""No recovery flag can initialize a new host or bypass required evidence."""
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
from unittest import TestCase
import sys

ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/"src"),str(ROOT/"scripts")]
from connected_bench_supervisor import _recovery_watch_inputs
from lfc_foundation.ecosystem.manifest import ReleaseError

class RecoveryWatchInputs(TestCase):
    def test_no_creation_on_missing_or_wrong_proof(self):
        with TemporaryDirectory() as td:
            root=Path(td)
            args=SimpleNamespace(command="watch",recovery_generation_evidence_sha256="a"*64,
                migration_evidence_sha256="b"*64,host_root=root/"host",cache=root/"cache",runtime=root/"runtime")
            with self.assertRaises(ReleaseError):_recovery_watch_inputs(args)
            self.assertEqual(list(root.iterdir()),[])
            args.migration_evidence_sha256=None
            with self.assertRaises(ReleaseError):_recovery_watch_inputs(args)
            self.assertEqual(list(root.iterdir()),[])
            args.migration_evidence_sha256="b"*64
            for p in (args.host_root,args.cache,args.runtime):p.mkdir(mode=0o700)
            with self.assertRaises(ReleaseError):_recovery_watch_inputs(args)
            self.assertEqual(list(args.host_root.iterdir()),[])
            for name in ("state.json","host-binding.json"):
                file=args.host_root/name;file.write_text("{}");file.chmod(0o600)
            _recovery_watch_inputs(args)
            args.recovery_generation_evidence_sha256="bad"
            with self.assertRaises(ReleaseError):_recovery_watch_inputs(args)
            args.recovery_generation_evidence_sha256=None
            _recovery_watch_inputs(args)
