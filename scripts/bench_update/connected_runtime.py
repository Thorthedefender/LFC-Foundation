"""Connected-account readiness gate for the synthetic host updater.

Only explicitly reviewed, immutable shared-service cohorts may be started.
A disposable loopback integration probe is an additional activation gate, not
a replacement for the persistent diagnostic stores or their continuity check.
"""
from hashlib import sha256
from pathlib import Path
from time import time
from subprocess import DEVNULL, TimeoutExpired, run
import sys

from lfc_foundation.ecosystem.engine import TestHostRuntime
from lfc_foundation.ecosystem.manifest import (MAX_MANIFEST, ReleaseError, parse_release,
    verify_artifacts,verify_compatibility,verify_release)
from lfc_foundation.release.artifacts import read_artifact
from native_bench import identity_cohort, round2_cohort, attendance_cohort, wake_cohort, department_cohort, role_cohort, pairing_cohort
from .cache import CHANNEL
from .reports import RESULTS,release_details
from .reviewed_adapter import declaration,projection,SELECTOR,child_trust_args,verify_successor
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
    evidence=verify_compatibility(read_artifact(release,"compatibility.json",MAX_MANIFEST),data)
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
        ("round2-role",role_cohort.FOUNDATION,role_cohort.PROVIDERS,role_cohort.LEVEL0_OWNER),
        ("round3-pairing",pairing_cohort.FOUNDATION,pairing_cohort.PROVIDERS,pairing_cohort.LEVEL0_OWNER),
    )
    selected=next((name for name,core,provider,owner in known
                   if core==foundation and providers=={**provider,"owner-service":owner}),None)
    if declaration(evidence) is not None:
        projection(release,data,evidence)
        selected=SELECTOR
    if selected is None:raise ReleaseError("Unreviewed connected account cohort")
    args=["--cohort",selected,"--foundation",str(release),"--self-test"]
    for name,lane in LANES.items():args.extend(("--"+name,str(release/rows[lane]["name"])))
    digest=sha256(manifest).hexdigest()
    if selected==SELECTOR:args.extend(("--reviewed-manifest-sha256",digest))
    return digest,tuple(args)


class ConnectedBenchRuntime(TestHostRuntime):
    """Host-local adapter that requires both account and diagnostic readiness."""

    def __init__(self,diagnostic,public_key,host,*,clock=time,report_failure=None):
        if not isinstance(diagnostic,TestHostRuntime):raise ReleaseError("Synthetic diagnostic runtime required")
        if type(public_key) is not bytes or len(public_key)!=32:raise ReleaseError("Independent signed test release trust required")
        self.diagnostic=diagnostic
        self.public_key,self.host,self.clock=public_key,host,clock
        if report_failure is not None and not callable(report_failure):
            raise ReleaseError("Invalid readiness reporter")
        self._report_failure=report_failure
        self._approved_manifest=None
        self._active_details=None
        self._prepared_previous=None

    def _emit(self,result,details=None):
        # Only an allowlisted phase and verified release projection leave the
        # adapter. No subprocess text, path, traceback, key or proof.
        if self._report_failure is None or result not in RESULTS["connected-readiness"]:return
        try:self._report_failure(result,details)
        except Exception:pass

    def _diagnostic_result(self,fallback):
        value=getattr(self.diagnostic,"last_readiness_failure",None)
        return value if type(value) is str and value in RESULTS["connected-readiness"] else fallback

    def _verified_arguments(self,release,*,known_good=True):
        release=Path(release).absolute()
        manifest=read_artifact(release,"manifest.json",MAX_MANIFEST)
        verified=verify_release(manifest,read_artifact(release,"manifest.ed25519",64),self.public_key,
            channel=CHANNEL,host_platform=self.host,clock=self.clock,known_good=known_good)
        digest,args=connected_arguments(release)
        if digest!=sha256(manifest).hexdigest():raise ReleaseError("Signed connected manifest changed during validation")
        # Projection is from the just verified bytes, never a reporting-only
        # read or a second authenticity decision.
        details=None
        if self._report_failure is not None:
            try:details=release_details(verified)
            except Exception:pass
        return digest,child_trust_args(args,self.public_key,self.host),details

    def prepare(self,current):
        self._prepared_previous=None
        try:
            if current is not None:
                raw=read_artifact(Path(current),"manifest.json",MAX_MANIFEST)
                data=verify_release(raw,read_artifact(Path(current),"manifest.ed25519",64),self.public_key,
                    channel=CHANNEL,host_platform=self.host,clock=self.clock,known_good=True)
                evidence=verify_compatibility(read_artifact(Path(current),"compatibility.json",MAX_MANIFEST),data)
                self._prepared_previous=(sha256(raw).hexdigest(),data,declaration(evidence))
            return self.diagnostic.prepare(current)
        except Exception:
            self._emit("backup-preflight-denied",self._active_details)
            raise

    def continuity(self,expected):
        try:
            result=self.diagnostic.continuity(expected)
            if not result:self._emit("continuity-denied",self._active_details)
            return result
        except Exception:
            self._emit("continuity-denied",self._active_details)
            raise

    def setup_fresh(self,release):
        self._verified_arguments(release,known_good=False)
        self.diagnostic.setup_fresh(release)

    def activate(self,release):
        try:
            digest,args,details=self._verified_arguments(release)
            if self._prepared_previous is not None:
                previous_sha,previous,previous_adapter=self._prepared_previous
                if digest!=previous_sha:
                    reviewed=args[args.index("--cohort")+1]==SELECTOR
                    if previous_adapter is not None and not reviewed:
                        raise ReleaseError("Reviewed adapter cannot return to historical selection")
                    if reviewed:
                        raw=read_artifact(Path(release),"manifest.json",MAX_MANIFEST)
                        if sha256(raw).hexdigest()!=digest:raise ReleaseError("Signed connected manifest changed")
                        verify_successor(previous,parse_release(raw))
        except Exception:
            self._emit("cohort-denied")
            raise
        self.stop()
        phase="account-probe-denied"
        try:
            # Run serially instead of loading two complete stacks concurrently
            # on a memory-constrained bench. All fixture state is disposable.
            try:
                run([sys.executable,"-E",str(ROOT/"account_bench.py"),*args],cwd=ROOT,
                    stdin=DEVNULL,stdout=DEVNULL,stderr=DEVNULL,check=True,timeout=300)
            except TimeoutExpired:
                phase="account-probe-timeout"
                raise
            phase="diagnostic-activation-denied"
            self.diagnostic.activate(release)
            phase="diagnostic-health-denied"
            if not self.diagnostic.health(release):raise ReleaseError("Diagnostic readiness denied")
            self._approved_manifest=digest
            self._active_details=details
        except Exception:
            if phase.startswith("diagnostic-"):phase=self._diagnostic_result(phase)
            self._emit(phase,details)
            self.stop()
            raise ReleaseError("Connected runtime readiness denied") from None

    def health(self,release):
        if release is None:return self._approved_manifest is None and self.diagnostic.health(None)
        try:
            digest,_,_=self._verified_arguments(release)
            if self._approved_manifest!=digest:return False
            healthy=self.diagnostic.health(release)
            if not healthy:self._emit(self._diagnostic_result("diagnostic-health-denied"),self._active_details)
            return healthy
        except (OSError,ValueError,ReleaseError):return False

    def stop(self):
        self._approved_manifest=None
        self._active_details=None
        self.diagnostic.stop()
