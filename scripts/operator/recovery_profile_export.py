"""Exclusive local recovery plan/profile exports; no service or activation."""
from hashlib import sha256
from pathlib import Path
from subprocess import run,TimeoutExpired
from tempfile import TemporaryDirectory
import json,os

from bench_profile import _path,_sha,_profile_bytes,load_profile,profile_digest
from recovery_dashboard_plan import load_plan
from lfc_foundation.ecosystem.engine import write_new,sync_dir
from lfc_foundation.ecosystem.manifest import ReleaseError
from lfc_foundation.values import encode_canonical,decode_canonical
from benchctl import ROOT,command


def _check(value):
    if not value:raise ReleaseError("Exact independently reviewed private TEST export required")


def _source(path,profile):
    path=_path(str(Path(path).absolute()),private=True)
    _path(str(path.parent),directory=True,private=True)
    raw=_profile_bytes(path)
    _check(load_profile(path,expected_sha=sha256(raw).hexdigest())==profile
           and profile.migration_sha is not None and profile.ci_policy is not None
           and profile.recovery_sha is None)
    return path,raw


def _publish(path,raw,verify,recheck):
    """Validate exact bytes in private temporary storage, publish no-replace."""
    _check(not path.exists() and not path.is_symlink())
    with TemporaryDirectory(prefix=".lfc-review-",dir=path.parent) as work:
        tmp=Path(work)/path.name
        write_new(tmp,raw)
        verify(tmp)
        recheck()
        os.link(tmp,path,follow_symlinks=False)
        sync_dir(path.parent)


def export_plan(profile_path,profile,profile_sha,p256_path,p256_sha,current_sha,target_sha,*,confirm=False):
    _check(confirm is True)
    path,original=_source(profile_path,profile)
    _check(_sha(profile_sha)==sha256(original).hexdigest())
    data={"schema_version":1,"profile":"test","operator_profile_sha256":profile_sha,
          "trusted_native_p256_key":str(_path(str(Path(p256_path).absolute()))),
          "trusted_native_p256_key_sha256":_sha(p256_sha),
          "current_manifest_sha256":_sha(current_sha),"candidate_manifest_sha256":_sha(target_sha)}
    raw=encode_canonical(data);digest=sha256(raw).hexdigest();out=path.parent/"recovery-review.json"
    def verify(tmp):load_plan(tmp,digest,path,profile)
    def recheck():_check(_source(path,profile)[1]==original)
    _publish(out,raw,verify,recheck)
    return {"status":"exported-private-review-plan","review_plan_sha256":digest,"review_plan":str(out),
            "profile":"test","activation_authorized":False}


def export_profile(profile_path,profile,plan_path,plan_sha,evidence,*,confirm=False):
    _check(confirm is True)
    evidence=_sha(evidence)
    path,original=_source(profile_path,profile)
    plan=load_plan(plan_path,plan_sha,path,profile)
    out=path.parent/"profile-recovery.json"
    _check(not out.exists() and not out.is_symlink())
    # The exact approved release and inert copy are reverified using the
    # normal protected supervisor command. No shell or watcher operation.
    args=command(profile,"recovery-cache-verify",recovery_delivery=plan.delivery(),recovery_evidence=evidence)
    try:result=run(args,cwd=ROOT,capture_output=True,timeout=300,check=False)
    except TimeoutExpired:raise ReleaseError("Inert generation review not confirmed") from None
    _check(result.returncode==0 and len(result.stdout)<=131072)
    report=decode_canonical(result.stdout.rstrip(b"\n"))
    _check(type(report) is dict and report.get("status")=="verified-inert-recovery-generation"
           and report.get("profile")=="test" and report.get("schema_version")==3
           and report.get("target_manifest_sha256")==plan.target_sha
           and report.get("generation_evidence_sha256")==evidence and report.get("activation_authorized") is False)
    value=json.loads(original)
    value.update(schema_version=2,recovery_generation_evidence_sha256=evidence)
    raw=encode_canonical(value);digest=sha256(raw).hexdigest()
    def verify(tmp):
        new=load_profile(tmp,expected_sha=digest)
        _check(new.recovery_sha==evidence and new.migration_sha==profile.migration_sha)
    def recheck():
        _check(_source(path,profile)[1]==original and load_plan(plan_path,plan_sha,path,profile)==plan)
    _publish(out,raw,verify,recheck)
    return {"status":"exported-private-recovery-profile","profile_sha256":digest,"profile_path":str(out),
            "generation_evidence_sha256":evidence,"profile":"test","activation_authorized":False}
