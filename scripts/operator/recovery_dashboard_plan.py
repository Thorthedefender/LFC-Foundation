"""Read-only, independently digest-pinned TEST dashboard recovery plan."""
from dataclasses import dataclass
from pathlib import Path
import json

from bench_profile import _check,_pairs,_path,_pinned,_sha,profile_digest
from bench_update.persistent_runtime import private_read
from hashlib import sha256


@dataclass(frozen=True)
class RecoveryPlan:
    p256:Path
    p256_sha:str
    current_sha:str
    target_sha:str

    def delivery(self,continuity=None):
        return (self.p256,self.p256_sha,self.current_sha,self.target_sha,
                continuity,continuity is not None)


def load_plan(path,expected_sha,profile_path,profile):
    """Bind the exact private plan bytes to the original reviewed profile."""
    _check(profile.ci_policy is not None and profile.migration_sha is not None
           and profile.recovery_sha is None)
    path=_path(str(Path(path).absolute()),private=True)
    _check(path!=Path(profile_path).absolute())
    raw=private_read(path.parent,path.name,8192)
    _check(sha256(raw).hexdigest()==_sha(expected_sha))
    value=json.loads(raw,object_pairs_hook=_pairs,parse_constant=lambda _: _check(False))
    _check(type(value) is dict and set(value)=={
        "schema_version","profile","operator_profile_sha256","trusted_native_p256_key",
        "trusted_native_p256_key_sha256","current_manifest_sha256","candidate_manifest_sha256"})
    _check(type(value["schema_version"]) is int and value["schema_version"]==1
           and value["profile"]=="test"
           and _sha(value["operator_profile_sha256"])==profile_digest(profile_path))
    p256=_path(value["trusted_native_p256_key"])
    p256_sha=_sha(value["trusted_native_p256_key_sha256"])
    _check(len(_pinned(p256,p256_sha,65))==65)
    current=_sha(value["current_manifest_sha256"]);target=_sha(value["candidate_manifest_sha256"])
    _check(current!=target)
    return RecoveryPlan(p256,p256_sha,current,target)
