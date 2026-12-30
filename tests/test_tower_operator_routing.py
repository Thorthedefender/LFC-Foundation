"""Local typed routing and no-touch denial tests. Never execute a supervisor."""
from pathlib import Path
from types import SimpleNamespace
from unittest import TestCase,main
from unittest.mock import patch
import sys

ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/"src"),str(ROOT/"scripts"),str(ROOT/"scripts"/"operator")]
from lfc_foundation.ecosystem.manifest import ReleaseError
from bench_update.github_source import GitHubReleaseSource,SourceError
from bench_update.tower_source import (TOWER_ROOT,TOWER_HOST,TOWER_SOURCE,LEGACY_SOURCE,
                                      TowerReleaseSource,validate_source_binding,bound_release_source)
from bench_update.cache import GitHubBenchCache
from benchctl import command
from tower_benchctl import main as tower_main

R=Path(TOWER_ROOT)
LEGACY_HOST="linux-armv7-cpython313"

def profile(**changes):
    return SimpleNamespace(**dict(dict(release_source=TOWER_SOURCE,host_platform=TOWER_HOST,bench_root=R,
               trusted=Path("/not-opened/trusted.bin"),trusted_sha="a"*64,
               baseline=Path("/not-opened/baseline"),baseline_sha="b"*64,
               cert=Path("/not-opened/test.crt"),key=Path("/not-opened/test.key"),
               ci_policy=Path("/not-opened/ci-policy.json"),ci_sha="c"*64,
               recovery_sha=None,migration_sha=None,bind="192.168.1.2",clients=("192.168.1.3",),lifetime=300,
               owner_bind=None,owner_inventory=None,promotion=None),**changes))

class Routing(TestCase):
    def test_tower_command_fixed_source_only_explicit_route(self):
        p=profile()
        with self.assertRaises(ReleaseError):command(p,"status")
        args=command(p,"status",tower_route=True)
        self.assertEqual(args[args.index("--release-source")+1],TOWER_SOURCE)
        self.assertEqual(args[args.index("--host-root")+1],str(R/"host"))
        self.assertEqual(args[-1],"status")

    def test_legacy_command_default_and_tower_cross_route_denied(self):
        p=profile(release_source=LEGACY_SOURCE,host_platform=LEGACY_HOST,bench_root=Path("/not-opened/legacy"))
        self.assertNotIn("--release-source",command(p,"status"))
        with self.assertRaises(ReleaseError):command(p,"status",tower_route=True)
        for p in (profile(host_platform=LEGACY_HOST),profile(bench_root=Path("/mnt/plex"))):
            with self.assertRaises(ReleaseError):command(p,"status",tower_route=True)

    def test_existing_confirmation_and_policy_checks_retained(self):
        with self.assertRaises(ReleaseError):command(profile(),"bootstrap",tower_route=True,confirm=False)
        with self.assertRaises(ReleaseError):command(profile(ci_policy=None),"watch",tower_route=True)
        with self.assertRaises(ReleaseError):command(profile(),"recovery-cache-stage",tower_route=True)
        with self.assertRaises(ReleaseError):command(profile(),"session",tower_route=True,output=Path("/not-opened/session"),master=True)

    def test_tower_exact_root_host_and_runtime_binding_before_operations(self):
        validate_source_binding(TOWER_SOURCE,TOWER_HOST,R/"cache",R/"host",R/"runtime","watch")
        validate_source_binding(TOWER_SOURCE,TOWER_HOST,R/"cache",R/"host",None,"status")
        for args in (
          (TOWER_SOURCE,LEGACY_HOST,R/"cache",R/"host",None,"status"),
          (TOWER_SOURCE,TOWER_HOST,R/"cache",Path("/not-opened/other-host"),None,"status"),
          (TOWER_SOURCE,TOWER_HOST,R/"cache",R/"host",Path("/not-opened/other-runtime"),"watch"),
          (TOWER_SOURCE,TOWER_HOST,R/"cache",R/"host",None,"watch"),
          (TOWER_SOURCE,TOWER_HOST,R/"cache",R/"host",None,"recovery-cache-stage"),
          (LEGACY_SOURCE,TOWER_HOST,R/"cache",R/"host",None,"status"),
          ("other",TOWER_HOST,R/"cache",R/"host",None,"status")):
            with self.subTest(args=args),self.assertRaises(SourceError):validate_source_binding(*args)
        validate_source_binding(LEGACY_SOURCE,LEGACY_HOST,"/not-opened/pi/cache","/not-opened/pi/host",None,"status")

    def test_cache_guard_before_mutation(self):
        legacy=GitHubReleaseSource()
        tower=bound_release_source(TOWER_SOURCE)
        self.assertIs(type(tower),TowerReleaseSource)
        with patch("bench_update.cache.protected_dir") as protected:
            for args in ((R/"cache",legacy,b"a"*32,TOWER_HOST),
                         (R/"cache",tower,b"a"*32,LEGACY_HOST),
                         (R/"other",tower,b"a"*32,TOWER_HOST)):
                with self.assertRaises(SourceError):GitHubBenchCache(*args)
            protected.assert_not_called()

    def test_approved_tower_route_uses_existing_args(self):
        p=profile()
        watch=command(p,"watch",tower_route=True,once=True)
        self.assertIn("--expected-baseline-manifest-sha256",watch)
        self.assertIn("--ci-policy-sha256",watch)
        self.assertIn("--once",watch)
        bootstrap=command(p,"bootstrap",tower_route=True,confirm=True)
        self.assertIn("bootstrap-local",bootstrap)
        self.assertIn("--expected-manifest-sha256",bootstrap)

    def test_dedicated_cli_requires_explicit_confirmation_before_read(self):
        base=["--profile","/not-opened/profile","--expected-profile-sha256","a"*64,
              "--preparation","/not-opened/plan","--expected-preparation-sha256","b"*64]
        with patch("tower_benchctl.load_tower_profile") as load,patch("tower_benchctl.run") as run:
            for mode in ("bootstrap","watch","session"):
                with self.assertRaises(SystemExit):tower_main(base+[mode])
            load.assert_not_called()
            run.assert_not_called()

if __name__=="__main__":main(verbosity=2)
