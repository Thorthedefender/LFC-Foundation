import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from lfc_foundation.values import parse_id


class DemoTests(unittest.TestCase):
    def test_reference_application(self):
        r=subprocess.run([sys.executable,"-m","lfc_foundation","framework-demo","--label","Synthetic example"],capture_output=True,text=True)
        self.assertEqual(r.returncode,0)
        value=json.loads(r.stdout)
        self.assertEqual(value["startup"]["state"],"READY")
        self.assertTrue(value["startup"]["ready"])
        self.assertEqual(value["result"]["label"],"Synthetic example")
        self.assertEqual(parse_id(value["result"]["id"]),value["result"]["id"])
        self.assertEqual(value["shutdown"]["state"],"STOPPED")
        self.assertFalse(value["network_enabled"])

    def test_demo_rejects_invalid_payload_and_config(self):
        r=subprocess.run([sys.executable,"-m","lfc_foundation","framework-demo","--label",""],capture_output=True,text=True)
        self.assertEqual(r.returncode,3)
        self.assertEqual(json.loads(r.stderr)["code"],"PAYLOAD_INVALID")
        with tempfile.TemporaryDirectory() as temp:
            p=Path(temp)/"invalid.json"
            p.write_text('{"schema_version":1,"profile":"production","log_level":"INFO"}',encoding="utf-8")
            r=subprocess.run([sys.executable,"-m","lfc_foundation","framework-demo","--config",str(p)],capture_output=True,text=True)
            self.assertEqual(r.returncode,2)
