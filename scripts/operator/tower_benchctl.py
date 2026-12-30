"""Explicit Tower-only TEST operator routing; existing admission gates retained.

The legacy operator entry point cannot load this profile. This command does
not install/start persistent services or dispatch CI. Actual use requires an
independently signed baseline, reviewed private profile and explicit approvals.
"""
from argparse import ArgumentParser
from datetime import datetime,timezone
from pathlib import Path
from subprocess import run
from uuid import uuid4
import json,sys

ROOT=Path(__file__).resolve().parents[2]
sys.path[:0]=[str(ROOT/"src"),str(ROOT/"scripts"),str(Path(__file__).resolve().parent)]
from lfc_foundation.ecosystem.engine import protected_dir
from lfc_foundation.ecosystem.manifest import ReleaseError
from bench_profile import load_tower_profile,_path,_pinned,_sha
from benchctl import command
from bench_preflight import probe
from profile_service import existing_host

def main(argv=None):
    p=ArgumentParser(description=__doc__)
    p.add_argument("--profile",type=Path,required=True)
    p.add_argument("--expected-profile-sha256",required=True)
    p.add_argument("--preparation",type=Path,required=True)
    p.add_argument("--expected-preparation-sha256",required=True)
    modes=p.add_subparsers(dest="mode",required=True)
    for name in ("profile-check","status","generation-status","generation-store-status"):
        modes.add_parser(name)
    bootstrap=modes.add_parser("bootstrap")
    bootstrap.add_argument("--confirm-new-test-host",required=True,action="store_true")
    watch=modes.add_parser("watch")
    watch.add_argument("--confirm-reviewed-test-watch",required=True,action="store_true")
    watch.add_argument("--once",action="store_true")
    session=modes.add_parser("session")
    session.add_argument("--confirm-reviewed-test-session",required=True,action="store_true")
    session.add_argument("--tiles",action="store_true")
    session.add_argument("--selected",action="store_true")
    a=p.parse_args(argv)
    try:
        raw=_pinned(_path(str(a.preparation.absolute())),_sha(a.expected_preparation_sha256),4096)
        profile=load_tower_profile(a.profile,expected_sha=a.expected_profile_sha256,
                                   preparation_raw=raw,expected_preparation_sha256=a.expected_preparation_sha256)
        if probe(ROOT)["candidate_host_platform"]!=profile.host_platform:
            raise ReleaseError("Actual Tower TEST architecture mismatch")
        if a.mode=="profile-check":
            print(json.dumps({"status":"verified-tower-local-profile","profile":"test","release_source":profile.release_source,
                              "host_platform":profile.host_platform,"actual_target_approval":False,
                              "deployment_authorized":False},sort_keys=True))
            return 0
        if a.mode=="watch":
            existing_host(profile)
        output=None
        if a.mode=="session":
            if a.selected and profile.migration_sha is None:
                raise ReleaseError("Exact reviewed selected credential generation required")
            # Actual session only after independent owner consent, not preparation.
            output=protected_dir(profile.bench_root/"sessions")/(datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")+"-"+str(uuid4()))
        cmd=command(profile,a.mode,tower_route=True,confirm=getattr(a,"confirm_new_test_host",False),
                    once=getattr(a,"once",False),tiles=getattr(a,"tiles",False),
                    selected=getattr(a,"selected",False),output=output)
        return run(cmd,cwd=ROOT,check=False).returncode
    except (OSError,ValueError,TypeError,RuntimeError,ReleaseError):
        print("Private Tower TEST operator request denied.",file=sys.stderr)
        return 2
    except KeyboardInterrupt:
        return 0

if __name__=="__main__":
    raise SystemExit(main())
