"""Exercise the read-only inventory against the two real unsigned checkpoints."""
import importlib.util
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

SCRIPT = Path(__file__).resolve().parents[1] / "scripts/round4_candidate_inventory.py"
spec = importlib.util.spec_from_file_location("candidate_inventory", SCRIPT)
tool = importlib.util.module_from_spec(spec)
spec.loader.exec_module(tool)
current, historical = map(Path, sys.argv[1:3])
sys.argv[1:] = []

class CandidateInventory(unittest.TestCase):
    def test_exact_checkpoint_is_not_release(self):
        result = tool.inventory(current)
        self.assertEqual(result["service_archives_verified"], 6)
        self.assertEqual(result["native_lanes_accepted"], 0)
        self.assertTrue(all(r["file_observation"] == "not-checked" for r in result["native_lanes"]))
        for flag in ("signed_release_verified", "ci_review_verified", "tower_readiness_verified", "installation_authorized"):
            self.assertIs(result[flag], False)

    def test_old_checkpoint_refused(self):
        with self.assertRaises(ValueError):
            tool.inventory(historical)

    def test_missing_native_directory_not_created(self):
        with tempfile.TemporaryDirectory() as root:
            missing = Path(root) / "missing"
            with self.assertRaises(ValueError):
                tool.inventory(current, missing)
            self.assertFalse(missing.exists())

    def test_empty_native_directory_distinguishes_four_lanes(self):
        with tempfile.TemporaryDirectory() as root:
            result = tool.inventory(current, Path(root))
            self.assertEqual(len(result["native_lanes"]), 4)
            self.assertTrue(all(r["file_observation"] == "missing" for r in result["native_lanes"]))
            self.assertEqual({r["source_state"] for r in result["native_lanes"]},
                             {"reviewed-source-current", "historical-source", "historical-provider"})

    def test_placeholder_never_claimed_exact(self):
        with tempfile.TemporaryDirectory() as root:
            path = Path(root) / tool.NATIVE[0]["name"]
            path.write_bytes(b"fixture placeholder")
            result = tool.inventory(current, Path(root))
            self.assertEqual(result["native_lanes"][0]["file_observation"], "not-exact")
            self.assertEqual(path.read_bytes(), b"fixture placeholder")
            self.assertEqual(result["native_lanes_accepted"], 0)

    def test_cli_holds_old_and_reports_current(self):
        good = subprocess.run([sys.executable, str(SCRIPT), str(current)], capture_output=True, text=True)
        self.assertEqual(good.returncode, 0)
        self.assertEqual(json.loads(good.stdout)["status"], "inventory-only")
        old = subprocess.run([sys.executable, str(SCRIPT), str(historical)], capture_output=True, text=True)
        self.assertEqual(old.returncode, 2)
        self.assertEqual(old.stdout, "")

if __name__ == "__main__":
    unittest.main()
