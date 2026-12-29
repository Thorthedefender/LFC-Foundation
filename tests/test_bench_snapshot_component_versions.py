"""Fixed cohort version observations, not installation or health verification."""
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/"scripts/operator"))
from bench_snapshot_import import import_bundle
from bench_snapshot_view import COMPONENT_IDS,presentation

NOW=1798508000

def fixture(versions):
    return {"profile":"test","schema_version":1,"observed_at":NOW-3,
            "journal":{"highwater":9,"current":{"sequence":8,"components":versions}}}

class ComponentVersions(unittest.TestCase):
    def page(self,versions):
        return presentation(import_bundle(fixture(versions)),NOW)["Updater"]
    def test_exact_full_cohort(self):
        versions={k:f"0.1.0-dev.{i+1}" for i,k in enumerate(COMPONENT_IDS)}
        page=self.page(versions)
        self.assertIn("12 of 12 known labels",page)
        for key,value in versions.items():self.assertIn(f"{key}: {value}",page)
    def test_partial_with_missing_not_zero(self):
        page=self.page({"foundation-core":"0.1.0-dev.65"})
        self.assertIn("1 of 12 known labels",page)
        self.assertIn("registration-service: Unavailable",page)
    def test_unknown_component_not_carried(self):
        out=import_bundle(fixture({"foundation-core":"0.1.0-dev.65","fixture-private-marker":"fixture-private-marker"}))
        self.assertNotIn("fixture-private-marker",json.dumps(out))
        self.assertNotIn("fixture-private-marker",presentation(out,NOW)["Updater"])
    def test_invalid_labels_are_unavailable(self):
        for value in ("", "unknown", True, "0.1.0\nfixture", "1.2.3-"+"x"*70):
            with self.subTest(value=value):
                with self.assertRaises(ValueError):import_bundle(fixture({"foundation-core":value}))
                direct={"profile":"test","update":{"profile":"test","schema_version":1,"journal":{"current":{"component_versions":{"foundation-core":value}}}}}
                self.assertIn("Component version observation unavailable",presentation(direct,NOW)["Updater"])
    def test_release_observation_not_actual_installation(self):
        page=self.page({"foundation-core":"0.1.0-dev.65"})
        self.assertIn("Current sequence: 8",page)
        self.assertIn("Highwater: 9",page)
        self.assertIn("installation and live health are not verified",page)
        self.assertIn("Imported observation: 3s old",page)
    def test_cli_import_to_viewer(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp);raw=root/"status.json";raw.write_text(json.dumps(fixture({"owner-windows":"0.1.0-dev.23"})))
            data=subprocess.check_output([sys.executable,str(ROOT/"scripts/operator/bench_snapshot_import.py"),"--update",str(raw)],text=True)
            bundle=root/"bundle.json";bundle.write_text(data)
            result=subprocess.check_output([sys.executable,str(ROOT/"scripts/operator/bench_snapshot_view.py"),str(bundle),"--once","Updater"],text=True)
            self.assertIn("owner-windows: 0.1.0-dev.23",result)
            self.assertIn("owner-android: Unavailable",result)
    def test_older_snapshot_compatible(self):
        bundle={"profile":"test","update":{},"generation":{},"service":{}}
        self.assertIn("Component version observation unavailable",presentation(bundle,NOW)["Updater"])

if __name__=="__main__":unittest.main()
