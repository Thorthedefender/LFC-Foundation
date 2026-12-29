"""Offline report import, then actual persistent viewer --once path."""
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
    return json.loads((ROOT/"tests/fixtures/round4_bench_snapshot.json").read_text())


class ImportTests(unittest.TestCase):
    def test_three_full_exports(self):
        data=fixture()
        update=data["update"]
        update["journal"]["current"].update(components={"foundation-core":"0.1.0-dev.65"},release_id="fixture")
        update["wake_history"]=[{"message":"ignored"}]
        data["generation"]["current_release_id"]="fixture"
        data["service"]["live_health_verified"]=False
        imported=import_bundle(update,data["generation"],data["service"])
        self.assertEqual(set(imported),{"profile","update","generation","service"})
        pages=presentation(imported,NOW)
        self.assertIn("Software sequence: 8",pages["Overview"])
        self.assertIn("Highwater: 9",pages["Overview"])
        self.assertIn("Watcher process (reported): active",pages["Overview"])
        self.assertNotIn("components",json.dumps(imported))
        self.assertNotIn("wake_history",json.dumps(imported))

    def test_partial_import_never_imputes_missing(self):
        imported=import_bundle(fixture()["update"],None,None)
        self.assertEqual(imported["generation"],{})
        self.assertEqual(imported["service"],{})
        self.assertIn("Sequence comparison unavailable",presentation(imported,NOW)["Overview"])

    def test_unknown_nested_values_not_preserved(self):
        data=fixture()
        data["update"]["journal"]["pending"]={"detail":"SYNTHETIC_PRIVATE_MARKER"}
        data["update"]["journal"]["current"]["private"]="SYNTHETIC_PRIVATE_MARKER"
        data["generation"]["private"]="SYNTHETIC_PRIVATE_MARKER"
        data["service"]["private"]="SYNTHETIC_PRIVATE_MARKER"
        out=import_bundle(data["update"],data["generation"],data["service"])
        self.assertNotIn("SYNTHETIC_PRIVATE_MARKER",json.dumps(out))
        self.assertEqual(out["update"]["journal"]["pending"],{"reported":True})

    def test_invalid_profile_rejected(self):
        data=fixture()["update"];data["profile"]="production"
        with self.assertRaises(ValueError):import_bundle(data,None,None)

    def test_invalid_numeric_not_converted(self):
        data=fixture()["update"];data["journal"]["current"]["sequence"]=True
        with self.assertRaises(ValueError):import_bundle(data,None,None)

    def test_unverified_generation_not_upgraded(self):
        data=fixture()["generation"];data["status"]="unavailable"
        out=import_bundle(None,data,None)
        self.assertIn("Generation evidence: Unavailable",presentation(out,NOW)["Database"])

    def test_service_without_timestamp_remains_untimed(self):
        data=fixture()["service"]
        out=import_bundle(None,None,data)
        self.assertIn("Observation time not provided",presentation(out,NOW)["Services"])

    def test_cli_uses_only_requested_local_files(self):
        with tempfile.TemporaryDirectory() as temp:
            root=Path(temp);data=fixture();raw=root/"status.json";raw.write_text(json.dumps(data["update"]))
            cmd=[sys.executable,str(ROOT/"scripts/operator/bench_snapshot_import.py"),"--update",str(raw)]
            result=subprocess.run(cmd,check=True,text=True,capture_output=True)
            bundle=root/"bundle.json";bundle.write_text(result.stdout)
            self.assertEqual(json.loads(raw.read_text()),data["update"])
            view=subprocess.check_output([sys.executable,str(ROOT/"scripts/operator/bench_snapshot_view.py"),str(bundle),"--once","Overview"],text=True)
            self.assertIn("Software sequence: 8",view)
            self.assertIn("Selected generation software sequence: Unavailable",view)

    def test_cli_duplicate_json_member_denied(self):
        with tempfile.TemporaryDirectory() as temp:
            raw=Path(temp)/"duplicate.json";raw.write_text('{"profile":"test","profile":"test","schema_version":1}')
            r=subprocess.run([sys.executable,str(ROOT/"scripts/operator/bench_snapshot_import.py"),"--update",str(raw)],text=True,capture_output=True)
            self.assertNotEqual(r.returncode,0);self.assertEqual(r.stdout,"")

    def test_cli_invalid_report_never_echoes_contents(self):
        with tempfile.TemporaryDirectory() as temp:
            raw=Path(temp)/"invalid.json";raw.write_text("SYNTHETIC_PRIVATE_MARKER")
            r=subprocess.run([sys.executable,str(ROOT/"scripts/operator/bench_snapshot_import.py"),"--update",str(raw)],text=True,capture_output=True)
            self.assertNotEqual(r.returncode,0);self.assertEqual(r.stdout,"")
            self.assertNotIn("SYNTHETIC_PRIVATE_MARKER",r.stderr)


if __name__=="__main__":unittest.main()
