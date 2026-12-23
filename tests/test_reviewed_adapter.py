"""Strict opt-in adapter declaration and compatible minimum-version pin policy."""
from copy import deepcopy
from pathlib import Path
from unittest.mock import patch
import sys,unittest
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/"src"),str(ROOT/"scripts")]
from bench_update.reviewed_adapter import (NAME,MARKER,PREFIX,FLOORS,SELECTOR,declaration,
    recipe_checks,projection,child_trust_args,verify_successor)
from lfc_foundation.ecosystem.manifest import ReleaseError


def metadata():
    rows=[]
    for lane,(version,digest) in FLOORS.items():
        suffix="-shared.zip" if lane=="foundation-shared" else ".pyz"
        name=("lfc-foundation" if lane.startswith("foundation") else lane)+"-0.1.0-dev."+str(version)+suffix
        rows.append({"id":lane,"version":f"0.1.0-dev.{version}","sha256":digest,"name":name,
            "dependencies":[{"id":"foundation-core","sha256":FLOORS["foundation-core"][1]}] if lane.endswith("-service") else []})
    return {"channel":"bench-fixture-test","artifacts":rows}


class ReviewedAdapterTests(unittest.TestCase):
    def test_only_explicit_one_marker(self):
        self.assertIsNone(declaration({"checks":["normal"]}))
        self.assertEqual(declaration({"checks":["normal",MARKER]}),NAME)
        self.assertEqual(recipe_checks(["normal"],NAME),["normal",MARKER])
        for checks in ([MARKER,MARKER],[PREFIX+"2:unknown"],[MARKER,PREFIX+"2:unknown"]):
            with self.assertRaises(ReleaseError):declaration({"checks":checks})
        for checks,adapter in (([MARKER],None),(["normal"],"unknown"),([],NAME)):
            with self.assertRaises(ReleaseError):recipe_checks(checks,adapter)
    def test_compatible_new_version_requires_exact_provider_verification(self):
        data=metadata();evidence={"checks":["review",MARKER]}
        website=next(row for row in data["artifacts"] if row["id"]=="website-service")
        website["version"]="0.1.0-dev.31";website["sha256"]="f"*64;website["name"]="website-service-0.1.0-dev.31.pyz"
        with patch("bench_update.reviewed_adapter.verify_service_runtime_pins") as pins:
            result=projection(Path("/tmp"),data,evidence)
            pins.assert_called_once_with(Path("/tmp"),data)
        self.assertEqual(result["providers"]["website"]["version"],"0.1.0-dev.31")
        self.assertEqual(result["providers"]["website"]["sha256"],"f"*64)
    def test_floor_same_version_equivocation_and_legacy_dependency_denied(self):
        evidence={"checks":[MARKER]}
        for mutation in ("old","substitute","higher-same","legacy-dependency","wrong-channel","wrong-foundation-name"):
            data=metadata();website=next(row for row in data["artifacts"] if row["id"]=="website-service")
            if mutation=="old":website["version"]="0.1.0-dev.29"
            elif mutation=="substitute":website["sha256"]="e"*64
            elif mutation=="higher-same":website["version"]="0.1.0-dev.31"
            elif mutation=="legacy-dependency":website["dependencies"]=[{"id":"foundation-legacy-core","sha256":"1"*64}]
            elif mutation=="wrong-channel":data["channel"]="development-test"
            else:data["artifacts"][0]["name"]="unreviewed.pyz"
            with patch("bench_update.reviewed_adapter.verify_service_runtime_pins") as pins:
                with self.assertRaises(ReleaseError):projection(Path("/tmp"),data,evidence)
                pins.assert_not_called()
    def test_successor_version_consistency(self):
        old=metadata();new=deepcopy(old)
        verify_successor(old,new)
        row=next(r for r in new["artifacts"] if r["id"]=="website-service")
        row["version"]="0.1.0-dev.31";row["sha256"]="b"*64
        verify_successor(old,new)
        for version,digest in (("0.1.0-dev.29","b"*64),("0.1.0-dev.30","b"*64),("0.1.0-dev.31",FLOORS["website-service"][1])):
            row["version"]=version;row["sha256"]=digest
            with self.assertRaises(ReleaseError):verify_successor(old,new)
    def test_independent_child_trust(self):
        host="linux-x86_64-cpython312"
        static=("--cohort","round2-role")
        self.assertEqual(child_trust_args(static,None,None),static)
        dynamic=("--cohort",SELECTOR)
        with self.assertRaises(ReleaseError):child_trust_args(dynamic,None,host)
        self.assertEqual(child_trust_args(dynamic,b"x"*32,host),(*dynamic,"--reviewed-key-hex",(b"x"*32).hex(),"--reviewed-host-platform",host))

if __name__=="__main__":unittest.main()
