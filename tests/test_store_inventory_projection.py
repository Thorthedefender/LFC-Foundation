"""Bounded redacted local store projection without caller authority."""
from copy import deepcopy
from pathlib import Path
from unittest.mock import patch
import sys,unittest
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/"src"),str(ROOT/"scripts")]
from bench_update.generation_store_inventory import OWNERS
from bench_update.store_inventory_projection import project,read_snapshot
from lfc_foundation.ecosystem.manifest import ReleaseError

def fixture():
    return {"schema_version":1,"profile":"test","status":"verified-committed-generation",
            "store_inventory_schema_version":1,"current_manifest_sha256":"1"*64,"generation_anchor_manifest_sha256":"2"*64,
            "selected_migrated_generation":True,"selected_recovery_generation":True,"pending_recovery":False,
            "current_sequence":7,"observed_at":100,"read_only":True,"live_health_checked":False,"activation_authorized":False,
            "stores":{n:{"owner":owner,"integrity":"verified","snapshot_bytes":4096,"applied_migrations":2,"latest_migration":2}
                      for n,owner in OWNERS.items()},
            "private_evidence":"secret-path","selected_store_continuity_sha256":"3"*64}

class ProjectionTests(unittest.TestCase):
    def test_minimal_fixed_projection(self):
        view=project(fixture(),clock=lambda:100)
        self.assertEqual(view["status"],"available")
        self.assertEqual(view["generation"],"recovery")
        self.assertTrue(view["retained_anchor"])
        self.assertEqual(set(view["stores"]),set(OWNERS))
        self.assertFalse(view["live_health_checked"] or view["operations_enabled"])
        for secret in ("secret-path","1"*64,"2"*64,"3"*64): self.assertNotIn(secret,str(view))
    def test_invalid_metadata_and_stale_fail_closed(self):
        for updates in ({"observed_at":69},{"observed_at":101},{"activation_authorized":True},{"current_sequence":True},
                        {"selected_migrated_generation":False},{"store_inventory_schema_version":True}):
            self.assertEqual(project({**fixture(),**updates},clock=lambda:100)["stores"],{})
        for change in ({"owner":"secret-path"},{"snapshot_bytes":True},{"latest_migration":9},{"unexpected":"secret"}):
            row=deepcopy(fixture());row["stores"]["staff"].update(change)
            result=project(row,clock=lambda:100)
            self.assertEqual(result["status"],"unavailable");self.assertEqual(result["stores"],{})
    def test_busy_unavailable_and_no_stale_rows(self):
        for error,outcome in ((BlockingIOError(),"busy"),(ReleaseError("private diagnostic"),"unavailable")):
            with patch("bench_update.store_inventory_projection.generation_status",side_effect=error):
                result=read_snapshot(None,None,None,None,clock=lambda:100)
                self.assertEqual(result["status"],outcome);self.assertEqual(result["stores"],{})
                self.assertIsNone(result["current_sequence"]);self.assertNotIn("private diagnostic",str(result))

if __name__=="__main__":unittest.main()
