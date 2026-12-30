"""Synthetic/read-only exact unsigned artifact correspondence; never execute artifacts."""
import importlib.util
import json
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

SCRIPT = Path(__file__).resolve().parents[1] / "scripts/round4_candidate_inventory.py"
spec = importlib.util.spec_from_file_location("candidate_inventory", SCRIPT)
tool = importlib.util.module_from_spec(spec)
spec.loader.exec_module(tool)
current, native = map(Path, sys.argv[1:3])
sys.argv[1:] = []
COHORT = "20261230-native"

class NativeSuccessors(unittest.TestCase):
    def test_all_exact_without_any_acceptance(self):
        r = tool.inventory(current, native, COHORT)
        self.assertEqual(r["service_archives_verified"], 6)
        self.assertEqual([x["file_observation"] for x in r["native_lanes"]], ["exact-unsigned-bytes"] * 4)
        self.assertEqual([x["version"] for x in r["native_lanes"]], ["0.1.0-dev.34","0.1.0-dev.32","0.1.0-dev.26","0.1.0-dev.24"])
        self.assertEqual(r["native_lanes_accepted"], 0)
        self.assertTrue(all(not x["current_cohort_accepted"] for x in r["native_lanes"]))
        for flag in ("signed_release_verified","ci_review_verified","tower_readiness_verified","installation_authorized"):
            self.assertIs(r[flag], False)

    def test_historical_equal_bytes_do_not_supply_successor_name(self):
        with tempfile.TemporaryDirectory() as root:
            dest = Path(root)
            old = tool.NATIVE[2]
            new = tool.NATIVE_SUCCESSORS[2]
            self.assertEqual(old["sha256"], new["sha256"])
            shutil.copyfile(native / new["name"], dest / old["name"])
            row = tool.inventory(current, dest, COHORT)["native_lanes"][2]
            self.assertEqual(row["file_observation"], "missing")
            self.assertEqual(row["historical_byte_identity"], old["version"])
            self.assertEqual(tool.inventory(current, dest)["native_lanes"][2]["file_observation"], "exact-unsigned-bytes")

    def test_current_bytes_changed_fail_without_mutation(self):
        with tempfile.TemporaryDirectory() as root:
            d = Path(root)
            row = tool.NATIVE_SUCCESSORS[1]
            p = d / row["name"]
            data = (native / row["name"]).read_bytes()
            mutated = data[:-1] + bytes([data[-1] ^ 1])
            p.write_bytes(mutated)
            self.assertEqual(tool.inventory(current, d, COHORT)["native_lanes"][1]["file_observation"], "not-exact")
            self.assertEqual(p.read_bytes(), mutated)

    def test_symlink_not_exact(self):
        with tempfile.TemporaryDirectory() as root:
            d = Path(root)
            n = tool.NATIVE_SUCCESSORS[0]["name"]
            (d / n).symlink_to((native / n).absolute())
            self.assertEqual(tool.inventory(current, d, COHORT)["native_lanes"][0]["file_observation"], "not-exact")

    def test_cli_explicit_cohort_and_unknown_denial(self):
        args = [sys.executable, str(SCRIPT), str(current), "--native-directory", str(native)]
        r = subprocess.run(args + ["--native-cohort", COHORT], capture_output=True, text=True, check=True)
        self.assertEqual(json.loads(r.stdout)["native_cohort"], COHORT)
        bad = subprocess.run(args + ["--native-cohort", "unreviewed"], capture_output=True, text=True)
        self.assertEqual(bad.returncode, 2)
        self.assertEqual(bad.stdout, "")

if __name__ == "__main__":
    unittest.main(verbosity=2)
