"""Read-only owner-pinned Tower private profile review. Never launch a service."""
from argparse import ArgumentParser
from pathlib import Path
import json,sys
ROOT=Path(__file__).resolve().parents[2]
sys.path[:0]=[str(ROOT/"src"),str(ROOT/"scripts"),str(Path(__file__).resolve().parent)]
from bench_profile import load_tower_profile,_path,_pinned,_sha
from lfc_foundation.ecosystem.manifest import ReleaseError

def review(profile,expected_profile_sha,preparation,preparation_sha):
    prep=_path(str(preparation.absolute()))
    raw=_pinned(prep,_sha(preparation_sha),4096)
    value=load_tower_profile(profile,expected_sha=expected_profile_sha,
                             preparation_raw=raw,expected_preparation_sha256=preparation_sha)
    return {"profile":"test","status":"tower-private-profile-review-only",
            "release_source":value.release_source,"host_platform":value.host_platform,
            "baseline_manifest_sha256":value.baseline_sha,"ci_policy_configured":value.ci_policy is not None,
            "actual_host_runtime_verified":False,"deployment_authorized":False,
            "activation_authorized":False,"ci_authorized":False}

def main():
    p=ArgumentParser(description=__doc__)
    p.add_argument("--profile",type=Path,required=True)
    p.add_argument("--expected-profile-sha256",required=True)
    p.add_argument("--preparation",type=Path,required=True)
    p.add_argument("--expected-preparation-sha256",required=True)
    a=p.parse_args()
    try:
        result=review(a.profile,a.expected_profile_sha256,a.preparation,a.expected_preparation_sha256)
    except (ReleaseError,ValueError,OSError,TypeError):
        p.exit(2,"Tower private TEST profile review denied. No launch or activation.\n")
    print(json.dumps(result,sort_keys=True))
if __name__=="__main__":main()
