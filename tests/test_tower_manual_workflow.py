"""Offline manual-only workflow and inert preparation correspondence checks."""
from hashlib import sha1
from pathlib import Path
import sys
import unittest

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/"scripts"))
from bench_update.tower_source import preparation,TOWER_TAG,TOWER_HOST,TOWER_ROOT

LEGACY = {
    "manual-arm313-semantic-validation.yml":"b4990b9e55beab3f47f0381c71d32a19880a50b9",
    "manual-cohort-validation.yml":"e2577d4707ee9468399a85ee1ab871a0038228d9",
    "manual-local-check.yml":"0a22d8e2803923dde158a50c8801dfb9f055952d",
}
def workflow():
    return (ROOT/".github/workflows/manual-tower-cohort-validation.yml").read_text()

class WorkflowReview(unittest.TestCase):
    def test_exact_inert_preparation(self):
        p=preparation((ROOT/"config/tower-test-preparation.json").read_bytes())
        self.assertEqual((p.release_tag,p.host_platform,p.storage_root),(TOWER_TAG,TOWER_HOST,TOWER_ROOT))

    def test_manual_dispatch_only_and_read_permissions(self):
        raw=workflow()
        trigger=raw.split("\npermissions:\n",1)[0].split("\non:\n",1)[1]
        self.assertEqual([line for line in trigger.splitlines() if line.startswith("  ") and not line.startswith("    ")],["  workflow_dispatch:"])
        self.assertIn("\npermissions:\n  contents: read\n",raw)
        self.assertNotIn("write-all",raw)
        self.assertNotIn("contents: write",raw)
        self.assertNotIn("actions: write",raw)

    def test_exact_source_and_independent_pin_forwarding(self):
        raw=workflow()
        self.assertIn('checkout --detach FETCH_HEAD',raw)
        self.assertIn('rev-parse HEAD)" = "$GITHUB_SHA"',raw)
        self.assertIn('--require-hashes -r requirements-offline-linux-x64.lock',raw)
        self.assertIn('scripts/ci_verify_tower_cohort.py --manifest-sha256 "$EXPECTED_MANIFEST_SHA" --test-public-key-hex "$PUBLIC_TEST_KEY" --preparation config/tower-test-preparation.json',raw)
        self.assertNotIn("scripts/ci_verify_cohort.py",raw)
        self.assertNotIn("gh workflow",raw)
        self.assertNotIn("gh release",raw)

    def test_legacy_workflow_bytes_unchanged(self):
        for name,expected in LEGACY.items():
            raw=(ROOT/".github/workflows"/name).read_bytes()
            self.assertEqual(sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest(),expected)

if __name__=="__main__":unittest.main(verbosity=2)
