import json, subprocess,sys,unittest
class Cli(unittest.TestCase):
    def test_demo(self):
        p=subprocess.run([sys.executable,"-m","lfc_foundation","diagnostic-demo"],capture_output=True,text=True)
        self.assertEqual(p.returncode,0)
        output=json.loads(p.stdout)
        self.assertEqual(output["problem"]["code"],"ACCESS_DENIED")
        self.assertEqual(output["event"]["correlation_id"],output["problem"]["correlation_id"])
        self.assertNotIn("SYNTHETIC-DO-NOT-EMIT",p.stdout)
