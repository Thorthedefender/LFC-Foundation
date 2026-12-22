import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from lfc_foundation.governance.io import MAX_BYTES

ROOT = Path(__file__).resolve().parents[1]


class GovernanceCliTests(unittest.TestCase):
    def invoke(self, dependencies):
        return subprocess.run([sys.executable, "-m", "lfc_foundation", "validate-governance",
                               "--governance", str(ROOT / "registry" / "governance.json"),
                               "--dependencies", str(dependencies)], capture_output=True, text=True)

    def test_valid(self):
        result = self.invoke(ROOT / "registry" / "dependencies.json")
        self.assertEqual(result.returncode, 0)
        self.assertEqual(json.loads(result.stdout), {"ok": True, "issue_count": 0, "issues": []})

    def test_schema_invalid(self):
        with tempfile.TemporaryDirectory() as temp:
            bad = Path(temp) / "invalid.json"
            bad.write_text('{"schema_version":1,"records":[{}],"compatibility":[]}', encoding="utf-8")
            result = self.invoke(bad)
            self.assertEqual(result.returncode, 3)
            self.assertFalse(json.loads(result.stdout)["ok"])

    def test_input_invalid(self):
        with tempfile.TemporaryDirectory() as temp:
            bad = Path(temp) / "invalid.json"
            for raw in (b'{"duplicate":1,"duplicate":2}', b'{"value":NaN}',
                        b'not-json', b'\xff', b'a' * (MAX_BYTES + 1)):
                with self.subTest(length=len(raw)):
                    bad.write_bytes(raw)
                    result = self.invoke(bad)
                    self.assertEqual(result.returncode, 2)
                    self.assertEqual(json.loads(result.stderr)["code"], "REGISTRY_INPUT_INVALID")

    def test_missing_file(self):
        with tempfile.TemporaryDirectory() as temp:
            result = self.invoke(Path(temp) / "not-there.json")
            self.assertEqual(result.returncode, 2)
