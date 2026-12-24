"""Independent local workspace identity / plan pin denial without real host access."""
from hashlib import sha256
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
from unittest.mock import patch
import sys,unittest
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/"src"),str(ROOT/"scripts"),str(ROOT/"scripts/operator")]
from lfc_foundation.values import encode_canonical
from lfc_foundation.ecosystem.manifest import ReleaseError
import profile_database_lab_plan as plan


class PlanIdentityTests(unittest.TestCase):
    def test_same_path_replaced_workspace_and_wrong_plan_denied(self):
        with TemporaryDirectory() as td:
            parent=Path(td);host=parent/"host";host.mkdir(mode=0o700);workspace=parent/"lab";workspace.mkdir(mode=0o700)
            profile_path=host/"profile.json";source=SimpleNamespace(baseline=host/"base",trusted=host/"pub",cert=host/"cert",key=host/"key")
            def fixture(*args):return profile_path,source,b"unused",host,host/"host",host/"cache",b"unused"
            out=parent/"plan.json"
            with patch.object(plan,"_profile",side_effect=fixture),patch.object(plan,"preview",return_value={}):
                result=plan.export(profile_path,"1"*64,"2"*64,"3"*64,workspace,out)
                self.assertEqual(result["status"],"reviewed-test-lab-dashboard-plan-exported")
                self.assertEqual(plan.load_plan(out,result["plan_sha256"],profile_path,source).workspace,workspace)
                with self.assertRaises(ReleaseError):plan.load_plan(out,"0"*64,profile_path,source)
                before=out.read_bytes()
                workspace.rename(parent/"original-lab");workspace.mkdir(mode=0o700)
                with self.assertRaises(ReleaseError):plan.load_plan(out,result["plan_sha256"],profile_path,source)
                self.assertEqual(out.read_bytes(),before)


if __name__=="__main__":unittest.main()
