"""Actual reviewed bytes, detached local inputs only."""
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

SCRIPT = Path(__file__).resolve().parents[1] / "scripts/round4_tower_unsigned_input_review.py"
ART, PINS = map(Path, sys.argv[1:3])
sys.argv[1:] = []

def run(art=ART,pins=PINS):
    return subprocess.run([sys.executable,str(SCRIPT),str(art),str(pins)],capture_output=True,text=True)

class InputReview(unittest.TestCase):
    def denied(self, art=ART, pins=PINS):
        result=run(art,pins)
        self.assertEqual(result.returncode,2,result.stderr)
        self.assertFalse(result.stdout)

    def test_complete_twelve_lane_detached_input(self):
        result=run()
        self.assertEqual(result.returncode,0,result.stderr)
        r=json.loads(result.stdout)
        self.assertEqual(r["artifact_count"],12)
        self.assertEqual(r["service_runtime_pins_verified"],4)
        self.assertEqual(r["native_source_pins_verified"],5)
        rows={row["id"]:row for row in r["artifact_rows"]}
        self.assertEqual(rows["website-service"]["dependencies"][0]["id"],"foundation-core")
        self.assertEqual(rows["staff-windows"]["dependencies"][0]["id"],"foundation-legacy-shared")
        for flag in ("actual_host_runtime_verified","manifest_created","signing_authorized","ci_authorized","connected_adapter_admitted","installation_authorized"):
            self.assertIs(r[flag],False)

    def test_legacy_pair_required(self):
        with tempfile.TemporaryDirectory() as root:
            a=Path(root)/"art";shutil.copytree(ART,a)
            (a/"lfc-foundation-0.1.0-dev.18-shared.zip").unlink()
            self.denied(a)

    def test_same_size_native_change_refused(self):
        with tempfile.TemporaryDirectory() as root:
            a=Path(root)/"art";shutil.copytree(ART,a)
            p=a/"lfc-owner-windows-0.1.0-dev.26.exe";raw=p.read_bytes()
            p.write_bytes(raw[:-1]+bytes([raw[-1]^1]))
            self.denied(a)

    def test_modified_provider_pin_refused(self):
        with tempfile.TemporaryDirectory() as root:
            p=Path(root)/"pins";shutil.copytree(PINS,p)
            f=p/"master-windows-provider.json";data=json.loads(f.read_text());data["provider_version"]="0.1.0-dev.38";f.write_text(json.dumps(data))
            self.denied(pins=p)

    def test_unexpected_artifact_refused(self):
        with tempfile.TemporaryDirectory() as root:
            a=Path(root)/"art";shutil.copytree(ART,a)
            (a/"extra.txt").write_text("synthetic")
            self.denied(a)

if __name__=="__main__":
    unittest.main(verbosity=2)
