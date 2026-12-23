"""Preview and explicitly sign local TEST CI evidence; no GitHub writes or Actions."""
from argparse import ArgumentParser
from pathlib import Path
import sys

from build import ROOT
from lfc_foundation.ecosystem.manifest import HOSTS, MAX_MANIFEST, ReleaseError
from lfc_foundation.values import decode_canonical
from bench_update.ci_gate import ReadOnlyActions
from bench_update.github_source import SourceError
from bench_update.ci_evidence import prepare, sign, read_local, digest


def main():
    parser = ArgumentParser(description=__doc__, epilog="Before both stages, independently inspect the actual CI job output for every selected run and attempt to confirm the original manifest digest. Successful job metadata alone is not proof of the CI input.")
    parser.add_argument("--candidate",type=Path,required=True)
    parser.add_argument("--host-platform",choices=sorted(HOSTS),required=True)
    parser.add_argument("--manifest-sha256",required=True)
    parser.add_argument("--trusted-key",type=Path,required=True)
    parser.add_argument("--trusted-key-sha256",required=True)
    parser.add_argument("--ci-policy",type=Path,required=True)
    parser.add_argument("--ci-policy-sha256",required=True)
    parser.add_argument("--attested-manifest-sha256",required=True)
    parser.add_argument("--attest-reviewed-job-output",action="store_true",required=True)
    sub = parser.add_subparsers(dest="command",required=True)
    review = sub.add_parser("prepare",help="Read-only exact metadata and unsigned owner review")
    review.add_argument("--runs",type=Path,required=True,help="Canonical JSON array of workflow_id/run_id/attempt records")
    review.add_argument("--output",type=Path,required=True)
    approve = sub.add_parser("sign",help="Explicitly approve reviewed evidence digest and sign locally")
    approve.add_argument("--preview",type=Path,required=True)
    approve.add_argument("--reviewed-evidence-sha256",required=True)
    approve.add_argument("--test-private-key",type=Path,required=True)
    approve.add_argument("--output",type=Path,required=True)
    args = parser.parse_args()
    try:
        public = read_local(args.trusted_key,32)
        policy = read_local(args.ci_policy,MAX_MANIFEST)
        common=(args.candidate,args.host_platform,public,args.trusted_key_sha256,
                policy,args.ci_policy_sha256,args.manifest_sha256,args.attested_manifest_sha256,
                args.attest_reviewed_job_output)
        reader = ReadOnlyActions()
        if args.command=="prepare":
            evidence=prepare(*common,decode_canonical(read_local(args.runs,MAX_MANIFEST)),reader,args.output)
            print("Unsigned TEST evidence SHA-256:",digest(evidence))
            print("Review exact ci-evidence.json and owner-review.json; job metadata alone does not prove CI input.")
        else:
            result=sign(*common,args.preview,args.reviewed_evidence_sha256,args.test_private_key,reader,args.output)
            print("Locally signed TEST CI evidence SHA-256:",result)
        print("No publication, CI dispatch, production approval or activation.")
        return 0
    except (ValueError, OSError, SourceError, TypeError, KeyError):
        print("Local TEST CI evidence review/signing denied.",file=sys.stderr)
        return 2


if __name__=="__main__":
    raise SystemExit(main())
