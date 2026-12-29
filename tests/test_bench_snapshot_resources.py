"""Offline observation fixtures: never query real host resources."""
from copy import deepcopy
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
    return {"contract_version":"1.0.0","profile":"test","org_id":"synthetic-org",
            "event_id":"synthetic-event","sampled_at_epoch":NOW-8,"status":"ready",
            "metrics":{"architecture":"armv7l","logical_cpus":4,"memory_total_kib":1048576,
                       "memory_available_kib":262144,"fixture_disk_total_bytes":1073741824,
                       "fixture_disk_free_bytes":536870912,"os_uptime_seconds":12345,
                       "load_1_milli":1234,"load_5_milli":500,"load_15_milli":0}}

class Resources(unittest.TestCase):
    def page(self,report,now=NOW):
        return presentation(import_bundle(resource_report=report),now)["Overview"]
    def test_labels_and_exact_units(self):
        page=self.page(fixture())
        for label in ("262,144 / 1,048,576 KiB (25.0% available)",
                      "536,870,912 / 1,073,741,824 bytes (50.0% free)",
                      "1.234 / 0.500 / 0.000","not CPU usage percent",
                      "Imported observation: 8s old","not bound to other reports",
                      "not live health"):
            self.assertIn(label,page)
    def test_zero_and_no_false_pressure(self):
        report=fixture()
        report["metrics"].update(memory_available_kib=0,fixture_disk_free_bytes=0)
        page=self.page(report)
        self.assertIn("0 / 1,048,576 KiB (0.0% available)",page)
        self.assertIn("0 / 1,073,741,824 bytes (0.0% free)",page)
        self.assertNotIn("healthy",page.lower())
    def test_unavailable_and_no_cached_metrics(self):
        report=fixture();report.update(status="unavailable",metrics=None)
        page=self.page(report)
        self.assertIn("Resource observation unavailable; no cached measurement",page)
        self.assertNotIn("1,048,576",page)
        bad=fixture();bad["status"]="unavailable"
        with self.assertRaises(ValueError):import_bundle(resource_report=bad)
    def test_missing_legacy_and_invalid_direct(self):
        prior={"profile":"test","update":{},"generation":{},"service":{}}
        self.assertIn("Resource observation unavailable",presentation(prior,NOW)["Overview"])
        prior["resources"]={"profile":"test","metrics":{"memory_total_kib":123}}
        self.assertNotIn("123",presentation(prior,NOW)["Overview"])
    def test_missing_wrong_units_and_bounds(self):
        for field,value in (("memory_available_kib",True),("memory_total_kib",0),
                            ("fixture_disk_free_bytes",-1),("memory_available_kib",1048577),
                            ("fixture_disk_free_bytes",1073741825),("logical_cpus",4097),
                            ("architecture","private-marker"),("load_1_milli",1000000001),
                            ("memory_total_kib",2**53)):
            with self.subTest(field=field,value=value):
                report=fixture();report["metrics"][field]=value
                with self.assertRaises(ValueError):import_bundle(resource_report=report)
        report=fixture();del report["metrics"]["logical_cpus"]
        with self.assertRaises(ValueError):import_bundle(resource_report=report)
    def test_scope_private_and_extra_fields_removed(self):
        report=fixture();report["private_path"]="fixture-private-marker"
        report["metrics"]["unexpected"]="fixture-private-marker"
        data=import_bundle(resource_report=report)
        combined=json.dumps(data)+presentation(data,NOW)["Overview"]
        for marker in ("synthetic-org","synthetic-event","fixture-private-marker","org_id","event_id"):
            self.assertNotIn(marker,combined)
    def test_timestamp_is_preserved_not_current(self):
        report=fixture()
        page=self.page(report,NOW+121);self.assertIn("Older imported observation: 129s old",page)
        self.assertIn("ahead of this viewer clock",self.page(report,NOW-10))
        for value in (None,True,-1,0):
            report=fixture();report["sampled_at_epoch"]=value
            with self.assertRaises(ValueError):import_bundle(resource_report=report)
    def test_cli_import_and_reopen(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp);raw=root/"host.json";original=json.dumps(fixture());raw.write_text(original)
            bundle=root/"bundle.json"
            bundle.write_bytes(subprocess.check_output([sys.executable,str(ROOT/"scripts/operator/bench_snapshot_import.py"),
                                                        "--resources",str(raw)]))
            page=subprocess.check_output([sys.executable,str(ROOT/"scripts/operator/bench_snapshot_view.py"),
                                         str(bundle),"--once","Overview"],text=True)
            self.assertIn("25.0% available",page)
            self.assertEqual(raw.read_text(),original)
    def test_reject_other_profile_or_contract(self):
        for field,value in (("profile","production"),("contract_version","2.0.0"),("status","busy")):
            report=fixture();report[field]=value
            with self.assertRaises(ValueError):import_bundle(resource_report=report)

if __name__=="__main__":unittest.main()
