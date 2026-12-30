"""Local profile selection seams, no signed fixtures, host paths or launch."""
from hashlib import sha256
import json
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
from unittest import TestCase,main
from unittest.mock import patch
import sys
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/"src"),str(ROOT/"scripts"),str(ROOT/"scripts"/"operator")]
from bench_update.tower_source import TOWER_ROOT,TOWER_HOST,TOWER_TAG
from lfc_foundation.ecosystem.manifest import ReleaseError
from bench_profile import load_profile,load_tower_profile
from benchctl import command

PREP=json.dumps({"schema_version":1,"profile":"test","purpose":"tower-preparation-only",
                 "host_platform":TOWER_HOST,"storage_root":TOWER_ROOT,
                 "release_source":"tower-fixed-test","release_tag":TOWER_TAG,
                 "activation_authorized":False,"ci_authorized":False,"installation_authorized":False}).encode()
PREP_SHA=sha256(PREP).hexdigest()
def data(**changes):
    return json.dumps({"schema_version":3,"profile":"test","host_platform":TOWER_HOST,
                       "bench_root":TOWER_ROOT,"baseline":"/not-opened","baseline_manifest_sha256":"a"*64,
                       "trusted_key":"/not-opened","trusted_key_sha256":"b"*64,"tls_cert":"/not-opened",
                       "tls_key":"/not-opened","ci_policy":None,"ci_policy_sha256":None,
                       "migration_evidence_sha256":None,"session":{},"release_source":"tower-fixed-test",
                       "preparation_sha256":PREP_SHA,**changes}).encode()

class TowerProfileReview(TestCase):
    def load(self,raw,*,profile_sha=None,prep=PREP,prep_sha=PREP_SHA):
        with patch("bench_profile._profile_bytes",return_value=raw):
            return load_tower_profile(Path("/not-opened"),expected_sha=profile_sha if profile_sha is not None else sha256(raw).hexdigest(),
                                      preparation_raw=prep,expected_preparation_sha256=prep_sha)

    def test_default_loader_rejects_tower_schema(self):
        with patch("bench_profile._profile_bytes",return_value=data()),patch("bench_profile._path") as path:
            with self.assertRaises(ReleaseError):load_profile(Path("/not-opened"))
            path.assert_not_called()

    def test_tower_requires_exact_two_independent_pins(self):
        with patch("bench_profile._profile_bytes") as read:
            with self.assertRaises(ReleaseError):
                load_tower_profile(Path("/not-opened"),expected_sha="a"*64,
                                   preparation_raw=PREP,expected_preparation_sha256="0"*64)
            read.assert_not_called()
        with patch("bench_profile._path") as path:
            with self.assertRaises(ReleaseError):self.load(data(),profile_sha="0"*64)
            path.assert_not_called()

    def test_wrong_source_host_root_or_prep_pin_before_path(self):
        for change in ({"release_source":"legacy-fixed-test"},{"host_platform":"linux-armv7-cpython313"},
                       {"bench_root":"/mnt/plex"},{"preparation_sha256":"0"*64},{"schema_version":1},
                       {"schema_version":2},{"profile":"production"},{"unexpected":True}):
            with self.subTest(change=change),patch("bench_profile._path") as path:
                with self.assertRaises(ReleaseError):self.load(data(**change))
                path.assert_not_called()

    def test_exact_context_reaches_existing_private_root_check(self):
        with patch("bench_profile._path",side_effect=ReleaseError("root not touched")) as path:
            with self.assertRaisesRegex(ReleaseError,"root not touched"):self.load(data())
            path.assert_called_once_with(TOWER_ROOT,directory=True,private=True)

    def test_legacy_command_cannot_route_tower_profile(self):
        with self.assertRaisesRegex(ReleaseError,"not integrated"):
            command(SimpleNamespace(release_source="tower-fixed-test"),"status")

    def test_mutated_preparation_not_admitted_even_with_matching_digest(self):
        malformed=PREP.replace(TOWER_TAG.encode(),b"lfc-bench-approved")
        with patch("bench_profile._profile_bytes") as read:
            with self.assertRaises(ReleaseError):self.load(data(),prep=malformed,prep_sha=sha256(malformed).hexdigest())
            read.assert_not_called()

if __name__=="__main__":main(verbosity=2)
