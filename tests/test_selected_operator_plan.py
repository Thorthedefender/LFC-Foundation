"""Selected native mode is an explicit private operator plan."""
from pathlib import Path
from types import SimpleNamespace
from unittest import TestCase
from unittest.mock import patch
import sys

ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/"scripts"),str(ROOT/"scripts/operator")]
from benchctl import command
from connected_bench_supervisor import session_arguments
from lfc_foundation.ecosystem.manifest import ReleaseError


class SelectedOperatorPlan(TestCase):
    def profile(self,evidence):
        return SimpleNamespace(bench_root=Path("/tmp/synthetic-bench"),trusted=Path("/tmp/public"),
            trusted_sha="1"*64,host_platform="linux-x86_64-cpython312",migration_sha=evidence,
            baseline=Path("/tmp/baseline"),cert=Path("/tmp/cert"),key=Path("/tmp/key"),
            bind="192.168.1.143",clients=("192.168.1.20",),lifetime=60,owner_bind=None)

    def test_profile_selection_is_explicit_and_pinned(self):
        output=Path("/tmp/new-test-session")
        p=self.profile("a"*64)
        plain=command(p,"session",output=output)
        selected=command(p,"session",output=output,selected=True)
        prepared=command(p,"session",output=output,selected=True,prepare_selected=True)
        self.assertNotIn("--selected-credential-evidence-sha256",plain)
        self.assertEqual(selected[selected.index("--selected-credential-evidence-sha256")+1],p.migration_sha)
        self.assertNotIn("--prepare-selected-training",selected)
        self.assertIn("--prepare-selected-training",prepared)
        self.assertIn("--onsite-browser",command(p,"session",output=output,selected=True,onsite_browser=True))
        self.assertIn("--private-browser",command(p,"session",output=output,selected=True,private_browser=True))
        self.assertIn("--selected-tiles",command(p,"session",output=output,selected=True,private_browser=True,selected_tiles=True))
        with self.assertRaises(ReleaseError):command(p,"session",output=output,selected_tiles=True)
        with self.assertRaises(ReleaseError):command(p,"session",output=output,selected=True,selected_tiles=True,prepare_selected=True)
        with self.assertRaises(ReleaseError):command(p,"session",output=output,selected=True,private_browser=True,onsite_browser=True)
        with self.assertRaises(ReleaseError):command(p,"session",output=output,private_browser=True)
        with self.assertRaises(ReleaseError):command(p,"session",output=output,onsite_browser=True)
        for opts in ({"selected":True,"tiles":True},{"selected":True,"master":True},{"prepare_selected":True}):
            with self.assertRaises(ReleaseError):command(p,"session",output=output,**opts)
        with self.assertRaises(ReleaseError):command(self.profile(None),"session",output=output,selected=True)

    def test_exact_private_website_pin(self):
        from native_bench.selected_browser import eligible,WEBSITE34,WEBSITE35,WEBSITE36
        from native_bench.local_staff_pin import STAFF36,STAFF37,REG30,REG31
        from native_bench.pairing_cohort import FOUNDATION
        def row(name,version,digest):
            return {"name":f"lfc-{name}-0.1.0-dev.{version}.pyz",
                    "version":f"0.1.0-dev.{version}","sha256":digest}
        def reviewed(number,sha):
            return {"foundation":FOUNDATION,"providers":{"website":row("website",number,sha),
                "staff":row("staff-system",36,STAFF36),"reg":row("reg-system",30,REG30)}}
        self.assertTrue(eligible(reviewed(34,WEBSITE34)))
        self.assertFalse(eligible(reviewed(34,WEBSITE34),private=True))
        self.assertTrue(eligible(reviewed(35,WEBSITE35),private=True))
        self.assertTrue(eligible(reviewed(35,WEBSITE35)))
        self.assertFalse(eligible(reviewed(35,WEBSITE34),private=True))
        self.assertFalse(eligible(reviewed(36,WEBSITE35),private=True))
        combined=reviewed(36,WEBSITE36)
        combined["providers"].update(staff=row("staff-system",37,STAFF37),reg=row("reg-system",31,REG31))
        self.assertTrue(eligible(combined,private=True))
        self.assertTrue(eligible(combined))
        self.assertFalse(eligible({**combined,"providers":{**combined["providers"],
            "website":row("website",35,WEBSITE35)}},private=True))
        combined["providers"]["staff"]=row("staff-system",36,STAFF36)
        self.assertFalse(eligible(combined,private=True))
        combined["providers"]["reg"]=row("reg-system",30,REG30)
        self.assertFalse(eligible(combined,private=True))

    def test_supervisor_keeps_exact_owner_artifact_not_owner_listener(self):
        fields=SimpleNamespace(bind="192.168.1.143",client=["192.168.1.20"],output=Path("/tmp/out"),
            lifetime=60,tiles=False,owner_bind_ipv6=None,owner_inventory=None,promotion_baseline=None,
            promotion_baseline_key=None,promotion_candidate=None,promotion_candidate_key=None,
            owner_candidate_inventory=None,selected_credential_evidence_sha256="a"*64,prepare_selected_training=True)
        args=("--cohort","round3-reviewed-pairing","--foundation","/tmp/release","--self-test",
              "--owner-service","/tmp/release/owner.pyz")
        with patch("connected_bench_supervisor.connected_arguments",return_value=("a"*64,args)):
            selected=session_arguments(Path("/tmp/release"),fields,public_key=bytes(32),host_platform="linux-x86_64-cpython312")
            self.assertIn("--owner-service",selected)
            self.assertNotIn("--owner-bind-ipv6",selected)
            self.assertNotIn("--self-test",selected)
            fields.tiles=True
            with self.assertRaises(ReleaseError):
                session_arguments(Path("/tmp/release"),fields,public_key=bytes(32),host_platform="linux-x86_64-cpython312")
