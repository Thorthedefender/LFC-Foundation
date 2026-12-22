import json
import subprocess
import sys
import unittest

class CliTest(unittest.TestCase):
    def test_permissions(self):
        r=subprocess.run([sys.executable,"-m","lfc_foundation","permissions"],capture_output=True,text=True)
        self.assertEqual(r.returncode,0)
        doc=json.loads(r.stdout)
        self.assertFalse(doc["role_templates_are_grants"])
        self.assertIn("reg.badge.checkin",doc["actions"])
