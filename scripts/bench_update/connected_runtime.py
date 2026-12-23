"""Connected-account readiness gate for the synthetic host updater.

Only explicitly reviewed, immutable shared-service cohorts may be started.
A disposable loopback integration probe is an additional activation gate, not
a replacement for the persistent diagnostic stores or their continuity check.
"""
from hashlib import sha256
from pathlib import Path
from time import time
from subprocess import DEVNULL, run
import sys

from lfc_foundation.ecosystem.engine import TestHostRuntime
from lfc_foundation.ecosystem.manifest import (MAX_MANIFEST, ReleaseError, parse_release,
    verify_artifacts,verify_compatibility,verify_release)
from lfc_foundation.release.artifacts import read_artifact
from native_bench import identity_cohort, round2_cohort, attendance_cohort, wake_cohort, department_cohort
from .cache import CHANNEL
from account_bench import FOUNDATION, PINNED, OWNER_SERVICE, WEBSITE_ROUND2

ROOT=Path(__file__).resolve().parents[1]
LANES={"staff":"staff-service","reg":"registration-service","website":"website-service","owner-service":"owner-service"}


def connected_arguments(release):
    """Resolve only signed manifest-declared files for an exact reviewed cohort.

    The host update engine separately verifies signature, compatibility and
    all artifact bytes before passing a staged release to this adapter.
    """
    release=Path(release).absolute()
    manifest=read_artifact(release,"manifest.json",MAX_MANIFEST)
    data=parse_release(manifest)
    verify_compatibility(read_artifact(release,"compatibility.json",MAX_MANIFEST),data)
    verify_artifacts(release,data)
    rows={row["id"]:row for row in data["artifacts"]}
    try:
        foundation={rows[lane]["name"]:rows[lane]["sha256"] for lane in ("foundation-core","foundation-shared")}
        providers={name:rows[lane]["sha256"] for name,lane in LANES.items()}
    except KeyError as exc:
        raise ReleaseError("Missing signed connected bench lane") from exc
    known=(
        ("legacy",FOUNDATION,PINNED,OWNER_SERVICE),
        ("legacy",FOUNDATION,{**PINNED,"website":WEBSITE_ROUND2},OWNER_SERVICE),
        ("round2",round2_cohort.FOUNDATION,round2_cohort.PROVIDERS,round2_cohort.OWNER),
        ("round2-identity",identity_cohort.FOUNDATION,identity_cohort.PROVIDERS,identity_cohort.OWNER),
        ("round2-level0",identity_cohort.FOUNDATION,identity_cohort.PROVIDERS,identity_cohort.LEVEL0_OWNER),
        ("round2-attendance",attendance_cohort.FOUNDATION,attendance_cohort.PROVIDERS,attendance_cohort.LEVEL0_OWNER),
        ("round2-wake",wake_cohort.FOUNDATION,wake_cohort.PROVIDERS,wake_cohort.LEVEL0_OWNER),
        ("round2-department",department_cohort.FOUNDATION,department_cohort.PROVIDERS,department_cohort.LEVEL0_OWNER),
    )
    selected=next((name for name,core,provider,owner in known
                   if core==foundation and providers=={**provider,"owner-service":owner}),None)
    if selected is None:raise ReleaseError("Unreviewed connected account cohort")
    args=["--cohort",selected,"--foundation",str(release),"--self-test"]
    for name,lane in LANES.items():args.extend(("--"+name,str(release/rows[lane]["name"])))
    return sha256(manifest).hexdigest(),tuple(args)


class ConnectedBenchRuntime(TestHostRuntime):
    """Host-local adapter that requires both account and diagnostic readiness."""

    def __init__(self,diagnostic,public_key,host,*,clock=time):
        if not isinstance(diagnostic,TestHostRuntime):raise ReleaseError("Synthetic diagnostic runtime required")
        if type(public_key) is not bytes or len(public_key)!=32:raise ReleaseError("Independent signed test release trust required")
        self.diagnostic=diagnostic
        self.public_key,self.host,self.clock=public_key,host,clock
        self._approved_manifest=None

    def _verified_arguments(self,release,*,known_good=True):
        release=Path(release).absolute()
        manifest=read_artifact(release,"manifest.json",MAX_MANIFEST)
        verify_release(manifest,read_artifact(release,"manifest.ed25519",64),self.public_key,
            channel=CHANNEL,host_platform=self.host,clock=self.clock,known_good=known_good)
        digest,args=connected_arguments(release)
        if digest!=sha256(manifest).hexdigest():raise ReleaseError("Signed connected manifest changed during validation")
        return digest,args

    def prepare(self,current):
        return self.diagnostic.prepare(current)

    def continuity(self,expected):
        return self.diagnostic.continuity(expected)

    def setup_fresh(self,release):
        self._verified_arguments(release,known_good=False)
        self.diagnostic.setup_fresh(release)

    def activate(self,release):
        digest,args=self._verified_arguments(release)
        self.stop()
        try:
            # Run serially instead of loading two complete stacks concurrently
            # on a memory-constrained bench. All fixture state is disposable.
            run([sys.executable,"-E",str(ROOT/"account_bench.py"),*args],cwd=ROOT,
                stdin=DEVNULL,stdout=DEVNULL,stderr=DEVNULL,check=True,timeout=300)
            self.diagnostic.activate(release)
            if not self.diagnostic.health(release):raise ReleaseError("Diagnostic readiness denied")
            self._approved_manifest=digest
        except Exception:
            self.stop()
            raise ReleaseError("Connected runtime readiness denied") from None

    def health(self,release):
        if release is None:return self._approved_manifest is None and self.diagnostic.health(None)
        try:
            digest,_=self._verified_arguments(release)
            return self._approved_manifest==digest and self.diagnostic.health(release)
        except (OSError,ValueError,ReleaseError):return False

    def stop(self):
        self._approved_manifest=None
        self.diagnostic.stop()
