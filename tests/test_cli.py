import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from lfc_foundation.diagnostics import runtime_supported
from lfc_foundation.version import VERSION


class CliTests(unittest.TestCase):
    def invoke(self, *args):
        return subprocess.run([sys.executable, "-m", "lfc_foundation", *args], env=os.environ.copy(), capture_output=True, text=True)

    def test_runtime_policy(self):
        self.assertFalse(runtime_supported((3, 11, 9)))
        self.assertTrue(runtime_supported((3, 12, 0)))
        self.assertFalse(runtime_supported((4, 0, 0)))
        self.assertFalse(runtime_supported((3,)))

    def test_version(self):
        result = self.invoke("version")
        self.assertEqual(result.returncode, 0)
        self.assertEqual(result.stdout.strip(), VERSION)

    def test_doctor(self):
        result = self.invoke("doctor")
        self.assertEqual(result.returncode, 0)
        health = json.loads(result.stdout)
        self.assertTrue(health["ready"])
        self.assertEqual(health["profile"], "local")
        self.assertIs(health["network_enabled"], False)
        self.assertIs(health["product_release"], False)

    def test_invalid_config_is_safe(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "config.json"
            path.write_text('{"schema_version":1,"profile":"local","log_level":"INFO","secret":"synthetic-DO-NOT-LOG"}', encoding="utf-8")
            result = self.invoke("doctor", "--config", str(path))
            self.assertEqual(result.returncode, 2)
            self.assertEqual(json.loads(result.stderr)["code"], "CONFIG_INVALID")
            self.assertNotIn("synthetic-DO-NOT-LOG", result.stderr)

    def test_unknown_command(self):
        result = self.invoke("nonexistent")
        self.assertEqual(result.returncode, 2)
