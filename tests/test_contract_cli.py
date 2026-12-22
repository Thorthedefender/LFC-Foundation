import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

EX=Path(__file__).resolve().parents[1]/"contracts"/"examples"
BASE=str(EX/"demo-v1.json")


class ContractCliTests(unittest.TestCase):
    def run_cli(self,*args):
        return subprocess.run([sys.executable,"-m","lfc_foundation",*args],capture_output=True,text=True)

    def test_contract_check(self):
        r=self.run_cli("contract-check","--contract",BASE)
        self.assertEqual(r.returncode,0)
        self.assertEqual(json.loads(r.stdout)["operation_count"],2)

    def test_compare_codes(self):
        for name,expected in [("demo-v1-compatible.json",0),("demo-v1-breaking.json",3)]:
            r=self.run_cli("contract-compare","--old",BASE,"--new",str(EX/name))
            self.assertEqual(r.returncode,expected)
            self.assertEqual(json.loads(r.stdout)["compatible"],expected==0)

    def test_payload_and_negotiate(self):
        r=self.run_cli("contract-payload","--contract",BASE,"--operation","createDemoRegistration","--kind","request","--payload",str(EX/"demo-request.json"))
        self.assertEqual(r.returncode,0)
        r=self.run_cli("contract-negotiate","--contract",BASE,"--major","1","--tested-version","1.0.0","--require-capability","catalog.read")
        self.assertEqual(r.returncode,0)
        r=self.run_cli("contract-negotiate","--contract",BASE,"--major","1","--tested-version","1.1.0")
        self.assertEqual(r.returncode,3)
        self.assertEqual(json.loads(r.stdout)["code"],"VERSION_NOT_TESTED")

    def test_malformed_input_no_echo(self):
        with tempfile.TemporaryDirectory() as t:
            p=Path(t)/"bad.json";p.write_text('{"secret":"SYNTHETIC-DO-NOT-LOG","secret":"duplicate"}',encoding="utf-8")
            r=self.run_cli("contract-check","--contract",str(p))
            self.assertEqual(r.returncode,2)
            self.assertNotIn("SYNTHETIC-DO-NOT-LOG",r.stderr)
