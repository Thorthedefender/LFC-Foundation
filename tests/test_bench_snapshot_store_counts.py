"""Separate offline TEST store count observation, no current host queries."""
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/"scripts/operator"))
from bench_snapshot_import import import_bundle
from bench_snapshot_view import presentation

NOW=1798508000

def fixture():
    return {"profile":"synthetic-test","read_only":True,"generation_id":"fixture-private-marker",
            "scope":{"org":"fixture-private-marker","event":"fixture-private-marker"},
            "stores":{
            "staff":{"owner":"LFC-Staff-System","schema_sha256":"a"*64,"applied_migrations":19,"database_bytes":634880,
                     "counts":{"active_invited_local_staff":2,"ordinary_role_counts":{"volunteer":1,"registration-desk":1,"badge-operator":0},
                               "volunteer_requests":1,"committed_role_changes":1}},
            "reg":{"owner":"LFC-Reg-System","schema_sha256":"b"*64,"applied_migrations":14,"database_bytes":516096,
                   "counts":{"generation_local_attendee_accounts":1,"event_profiles":1,"confirmed_free_orders":1,"event_badges":1,"event_pending_orders":0}},
            "website":{"owner":"LFC-Website","schema_sha256":"c"*64,"applied_migrations":2,"database_bytes":73728,
                       "counts":{"event_editorial_pages":0,"event_published_pages":0}}},
            "live_service_health_checked":False}

class StoreCounts(unittest.TestCase):
    def page(self,value):return presentation(import_bundle(store_report=value),NOW)["Database"]
    def test_exact_three_store_counts(self):
        page=self.page(fixture())
        for label in ("LFC-Staff-System","Applied migrations (reported): 19","LFC-Reg-System",
                      "Applied migrations (reported): 14","LFC-Website","Applied migrations (reported): 2",
                      "active invited local staff: 2","Role badge-operator: 0","confirmed free orders: 1","event published pages: 0"):
            self.assertIn(label,page)
    def test_unknown_fields_removed(self):
        value=fixture();value["stores"]["staff"]["counts"]["private"]="fixture-private-marker"
        value["stores"]["unknown"]={"raw":"fixture-private-marker"}
        out=import_bundle(store_report=value)
        self.assertNotIn("fixture-private-marker",json.dumps(out))
        self.assertNotIn("fixture-private-marker",presentation(out,NOW)["Database"])
    def test_no_time_or_binding_implied(self):
        page=self.page(fixture())
        for label in ("Observation time not provided","not bound to the generation report","no data continuity or live health verified"):
            self.assertIn(label,page)
    def test_partial_unknown_not_zero(self):
        value=fixture();del value["stores"]["reg"];del value["stores"]["staff"]["counts"]["volunteer_requests"]
        page=self.page(value)
        self.assertIn("LFC-Reg-System:\n  Unavailable",page)
        self.assertIn("volunteer requests: Unavailable",page)
    def test_malformed_observation_not_imported_or_displayed(self):
        for key,val in (("applied_migrations",True),("database_bytes",-1),("schema_sha256","not a digest")):
            value=fixture();value["stores"]["reg"][key]=val
            with self.assertRaises(ValueError):import_bundle(store_report=value)
            self.assertIn("Store count observation unavailable",presentation({"profile":"test","stores":value},NOW)["Database"])
    def test_non_test_or_wrong_owner_not_imported(self):
        for value in (dict(fixture(),profile="production"),dict(fixture(),read_only=False)):
            with self.assertRaises(ValueError):import_bundle(store_report=value)
        value=fixture();value["stores"]["staff"]["owner"]="Other"
        with self.assertRaises(ValueError):import_bundle(store_report=value)
    def test_old_bundle_retains_unavailable_lane(self):
        page=presentation({"profile":"test","update":{},"generation":{},"service":{}},NOW)["Database"]
        self.assertIn("Store count observation unavailable",page)
    def test_cli_import_to_viewer(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp);raw=root/"stores.json";raw.write_text(json.dumps(fixture()))
            data=subprocess.check_output([sys.executable,str(ROOT/"scripts/operator/bench_snapshot_import.py"),"--stores",str(raw)],text=True)
            bundle=root/"bundle.json";bundle.write_text(data)
            result=subprocess.check_output([sys.executable,str(ROOT/"scripts/operator/bench_snapshot_view.py"),str(bundle),"--once","Database"],text=True)
            self.assertIn("Role volunteer: 1",result);self.assertIn("event badges: 1",result)
            self.assertEqual(json.loads(raw.read_text()),fixture())

if __name__=="__main__":unittest.main()
