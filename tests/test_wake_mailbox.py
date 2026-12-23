"""Local-only wake request lifecycle; no CI or network calls."""
from pathlib import Path
import sys
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"scripts"))
from tempfile import TemporaryDirectory
from unittest import TestCase
import os
from lfc_foundation.values import new_id
from bench_update.wake_mailbox import WakeMailbox,TTL,LIMIT
from bench_update.supervisor import BenchSupervisor
from unittest.mock import patch
from types import SimpleNamespace

class WakeMailboxTests(TestCase):
    def test_exact_idempotence_expiry_stale_completion(self):
        with TemporaryDirectory() as temp:
            now=[1800000000];m=WakeMailbox(Path(temp),clock=lambda:now[0])
            a,b,c=new_id(),new_id(),new_id();review="1"*64
            self.assertIsNone(m.pending())
            first=m.queue(a,review);self.assertEqual(first["status"],"queued");self.assertEqual(m.queue(a,review),first)
            with self.assertRaises(ValueError):m.queue(a,"2"*64)
            with self.assertRaises(ValueError):m.queue(b,review)
            self.assertEqual(m.pending(),first)
            self.assertIsNone(m.claim_current("2"*64));self.assertEqual(m.queue(a,review)["status"],"stale")
            self.assertEqual(m.queue(b,review)["status"],"queued");now[0]+=TTL
            self.assertIsNone(m.pending());self.assertEqual(m.queue(b,review)["status"],"expired")
            row=m.queue(c,review);self.assertEqual(row["status"],"queued")
            m.complete(a,"current");self.assertEqual(m.pending(),row)
            claimed=m.claim_current(review);self.assertEqual(claimed["status"],"processing")
            m.complete(c,"ci-denied");self.assertIsNone(m.pending())
            self.assertEqual(m.queue(c,review)["result"],"ci-denied")
            self.assertEqual(m.queue(a,review)["status"],"stale")
            with self.assertRaises(ValueError):m.queue(new_id(),review)
            now[0]+=60;d=new_id();m.queue(d,review)
            m.claim_current(review);self.assertIsNone(m.pending())
            m.abandon_processing();self.assertEqual(m.queue(d,review)["status"],"abandoned")
            self.assertIsNone(m.claim_current(review))
    def test_malformed_record_denied_without_overwrite(self):
        with TemporaryDirectory() as temp:
            m=WakeMailbox(Path(temp));m.path.write_bytes(b"broken");m.path.chmod(0o600)
            with self.assertRaises(ValueError):m.pending()
            with self.assertRaises(ValueError):m.queue(new_id(),"1"*64)
            self.assertEqual(m.path.read_bytes(),b"broken")
            m.path.chmod(0o644)
            with self.assertRaises(ValueError):m.pending()

    def test_history_capacity_and_replay_after_restart(self):
        with TemporaryDirectory() as temp:
            now=[1800000000];m=WakeMailbox(Path(temp),clock=lambda:now[0]);review="1"*64
            first=new_id();m.queue(first,review);m.claim_current(review);m.complete(first,"current")
            for _ in range(LIMIT-1):
                now[0]+=60;request=new_id();m.queue(request,review);m.claim_current(review);m.complete(request,"current")
            now[0]+=60
            restarted=WakeMailbox(Path(temp),clock=lambda:now[0])
            self.assertEqual(restarted.queue(first,review)["result"],"current")
            with self.assertRaises(ValueError):restarted.queue(first,"2"*64)
            with self.assertRaises(ValueError):restarted.queue(new_id(),review)
            self.assertIsNone(restarted.pending())

    def test_watch_early_check_preserves_regular_cadence(self):
        now=[0];calls=[];reports=[]
        class Stop:
            def is_set(self):return now[0]>=905
            def wait(self,seconds):now[0]+=seconds;return self.is_set()
        def tick(*,wake_only=False):
            calls.append((now[0],wake_only))
            if wake_only:return ("session-active" if now[0]==5 else "ci-denied",None)
            return "current",None
        mailbox=SimpleNamespace(pending=lambda:{"queued":True} if now[0] in (5,10) else None)
        supervisor=SimpleNamespace(tick=tick,mailbox=mailbox)
        with patch("bench_update.supervisor.monotonic",lambda:now[0]):
            BenchSupervisor.watch(supervisor,Stop(),on_result=reports.append)
        self.assertEqual(calls,[(0,False),(5,True),(10,True),(900,False)])
        self.assertEqual(reports,[("current",None),("ci-denied",None),("current",None)])
