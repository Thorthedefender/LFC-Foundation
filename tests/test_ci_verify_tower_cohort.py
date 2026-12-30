"""Inert routing tests with an in-memory source and stage seam; no signing/CI."""
from hashlib import sha256
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase,main
from unittest.mock import patch
import json
import subprocess
import sys

ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/"src"),str(ROOT/"scripts")]
from lfc_foundation.ecosystem.manifest import ReleaseError
from bench_update.github_source import GitHubReleaseSource
from bench_update.tower_source import TowerReleaseSource,TOWER_HOST,TOWER_ROOT,TOWER_TAG,preparation
from ci_verify_tower_cohort import verify_tower_exact

def plan():
    return preparation(json.dumps({"schema_version":1,"profile":"test","purpose":"tower-preparation-only",
                                    "host_platform":TOWER_HOST,"storage_root":TOWER_ROOT,
                                    "release_source":"tower-fixed-test","release_tag":TOWER_TAG,
                                    "activation_authorized":False,"ci_authorized":False,"installation_authorized":False}).encode())

class CacheSeam:
    """No network, signing or verification here; only record call sequence."""
    def __init__(self,source,root,host=TOWER_HOST,mode="staged"):
        self.source=source;self.host=host;self.root=root;self.mode=mode;self.calls=[]
    def poll(self,**kw):
        self.calls.append(("poll",kw))
        return self.mode,self.root if self.mode=="staged" else None
    def _verified(self,root):
        self.calls.append(("verify",root))

class TowerCI(TestCase):
    def test_legacy_and_wrong_host_denied_before_poll(self):
        for source,host in ((GitHubReleaseSource(),TOWER_HOST),(TowerReleaseSource(plan()),"linux-armv7-cpython313")):
            cache=CacheSeam(source,None,host)
            with self.assertRaises(ReleaseError):verify_tower_exact(cache,"a"*64)
            self.assertEqual(cache.calls,[])

    def test_invalid_digest_denied_before_poll(self):
        cache=CacheSeam(TowerReleaseSource(plan()),None)
        with self.assertRaises(ReleaseError):verify_tower_exact(cache,"invalid")
        self.assertEqual(cache.calls,[])

    def test_exact_pin_propagated_and_no_unavailable_stage(self):
        cache=CacheSeam(TowerReleaseSource(plan()),None,mode="busy")
        with self.assertRaises(ReleaseError):verify_tower_exact(cache,"a"*64)
        self.assertEqual(cache.calls,[("poll",{"expected_manifest_sha256":"a"*64})])

    def test_wrong_staged_bytes_denied_before_connected_checks(self):
        with TemporaryDirectory() as root:
            p=Path(root);(p/"manifest.json").write_bytes(b"synthetic wrong bytes")
            cache=CacheSeam(TowerReleaseSource(plan()),p)
            with patch("ci_verify_tower_cohort.connected_arguments") as connected:
                with self.assertRaises(ReleaseError):verify_tower_exact(cache,"a"*64)
                connected.assert_not_called()
            self.assertEqual(cache.calls,[("poll",{"expected_manifest_sha256":"a"*64})])

    def test_exact_seam_requires_connected_digest(self):
        with TemporaryDirectory() as root:
            p=Path(root);raw=b"synthetic seam input";(p/"manifest.json").write_bytes(raw)
            digest=sha256(raw).hexdigest();cache=CacheSeam(TowerReleaseSource(plan()),p)
            with patch("ci_verify_tower_cohort.connected_arguments",return_value=("b"*64,[])):
                with self.assertRaises(ReleaseError):verify_tower_exact(cache,digest)
            self.assertEqual(cache.calls,[("poll",{"expected_manifest_sha256":digest}),("verify",p)])

    def test_bad_cli_digest_no_network_or_prep_file(self):
        p=subprocess.run([sys.executable,str(ROOT/"scripts/ci_verify_tower_cohort.py"),
                          "--manifest-sha256","invalid","--test-public-key-hex","a"*64,
                          "--preparation","/not-used/preparation.json"],capture_output=True,text=True,timeout=10)
        self.assertNotEqual(p.returncode,0)
        self.assertIn("Explicit exact Tower TEST trust and manifest required",p.stderr)

if __name__=="__main__":main(verbosity=2)
