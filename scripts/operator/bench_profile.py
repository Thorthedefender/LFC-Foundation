"""Strict private local TEST operator profile; no launch or secrets."""
from dataclasses import dataclass
from hashlib import sha256
from ipaddress import IPv4Address,IPv4Network,IPv6Address,IPv6Network
from pathlib import Path
import json,os,re,stat

from lfc_foundation.ecosystem.manifest import (
    HOSTS,MAX_MANIFEST,ReleaseError,verify_release,verify_artifacts,verify_compatibility,
)
from lfc_foundation.release.artifacts import read_artifact
from bench_update.cache import CHANNEL
from bench_update.connected_runtime import connected_arguments
from bench_update.persistent_runtime import private_read

_HEX=re.compile(r"[a-f0-9]{64}")
_LAN=tuple(IPv4Network(x) for x in ("10.0.0.0/8","172.16.0.0/12","192.168.0.0/16"))
_ULA=IPv6Network("fc00::/7")


def _check(condition):
    if not condition:raise ReleaseError("Invalid private TEST operator profile")


def _pairs(pairs):
    result={}
    for k,v in pairs:
        _check(k not in result);result[k]=v
    return result


def _path(value,*,directory=False,private=False):
    _check(type(value) is str and 0<len(value)<=4096 and "\0" not in value)
    path=Path(value)
    _check(path.is_absolute() and path.resolve(strict=True)==path)
    info=path.lstat()
    _check((stat.S_ISDIR if directory else stat.S_ISREG)(info.st_mode))
    if private:_check(info.st_uid==os.geteuid() and not info.st_mode&0o077)
    return path


def _sha(value):
    _check(type(value) is str and _HEX.fullmatch(value) is not None)
    return value


def _pinned(path,expected,limit):
    data=read_artifact(path.parent,path.name,limit)
    _check(sha256(data).hexdigest()==expected)
    return data


def _ip(value):
    _check(type(value) is str)
    address=IPv4Address(value)
    _check(str(address)==value and any(address in net for net in _LAN))
    return value


@dataclass(frozen=True)
class BenchProfile:
    host_platform:str
    bench_root:Path
    baseline:Path
    baseline_sha:str
    trusted:Path
    trusted_sha:str
    cert:Path
    key:Path
    ci_policy:Path|None
    ci_sha:str|None
    migration_sha:str|None
    bind:str
    clients:tuple
    lifetime:int
    owner_bind:str|None
    owner_inventory:Path|None
    promotion:tuple|None
    recovery_sha:str|None=None


def _profile_bytes(path):
    path=_path(str(Path(path).absolute()),private=True)
    return private_read(path.parent,path.name,16384)


def profile_digest(path):
    return sha256(_profile_bytes(path)).hexdigest()


def load_profile(path,*,expected_sha=None):
    raw=_profile_bytes(path)
    if expected_sha is not None:
        _check(sha256(raw).hexdigest()==_sha(expected_sha))
    value=json.loads(raw,object_pairs_hook=_pairs,parse_constant=lambda _: _check(False))
    fields={"schema_version","profile","host_platform","bench_root","baseline","baseline_manifest_sha256",
        "trusted_key","trusted_key_sha256","tls_cert","tls_key","ci_policy","ci_policy_sha256",
        "migration_evidence_sha256","session"}
    _check(type(value) is dict and type(value.get("schema_version")) is int and value["schema_version"] in (1,2))
    recovery_profile=value["schema_version"]==2
    _check(set(value)==fields|({"recovery_generation_evidence_sha256"} if recovery_profile else set())
        and value["profile"]=="test" and type(value["host_platform"]) is str and value["host_platform"] in HOSTS)
    root=_path(value["bench_root"],directory=True,private=True)
    baseline=_path(value["baseline"],directory=True)
    _check(all(baseline!=root/name and root/name not in baseline.parents and baseline not in (root/name).parents
               for name in ("host","cache","runtime","sessions")))
    trusted=_path(value["trusted_key"]);trusted_sha=_sha(value["trusted_key_sha256"])
    public=_pinned(trusted,trusted_sha,32);_check(len(public)==32)
    baseline_sha=_sha(value["baseline_manifest_sha256"])
    manifest=_pinned(baseline/"manifest.json",baseline_sha,MAX_MANIFEST)
    # Known-good baseline can remain retained beyond its original freshness
    # window; bootstrap/watch still own fresh candidate admission.
    data=verify_release(manifest,read_artifact(baseline,"manifest.ed25519",64),public,
                        channel=CHANNEL,host_platform=value["host_platform"],known_good=True)
    verify_artifacts(baseline,data)
    verify_compatibility(read_artifact(baseline,"compatibility.json",MAX_MANIFEST),data)
    actual_digest,_=connected_arguments(baseline)
    _check(actual_digest==baseline_sha)
    cert=_path(value["tls_cert"]);key=_path(value["tls_key"],private=True)
    _check(cert!=key and trusted!=key)
    ci,ci_sha=value["ci_policy"],value["ci_policy_sha256"]
    _check((ci is None)==(ci_sha is None))
    if ci is not None:
        from bench_update.ci_gate import _policy
        ci=_path(ci,private=True);ci_sha=_sha(ci_sha)
        _policy(_pinned(ci,ci_sha,MAX_MANIFEST))
    migration=value["migration_evidence_sha256"]
    if migration is not None:_sha(migration)
    recovery=None
    if recovery_profile:
        _check(migration is not None and ci is not None)
        recovery=_sha(value["recovery_generation_evidence_sha256"])
        _check(recovery!=migration)
    session=value["session"]
    _check(type(session) is dict and set(session)=={"bind","clients","lifetime","owner_bind_ipv6","owner_inventory","promotion"})
    bind=_ip(session["bind"]);clients=session["clients"]
    _check(type(clients) is list and 1<=len(clients)<=8)
    clients=tuple(_ip(item) for item in clients)
    _check(len(set(clients))==len(clients) and bind not in clients)
    lifetime=session["lifetime"];_check(type(lifetime) is int and 60<=lifetime<=900)
    owner,inventory=session["owner_bind_ipv6"],session["owner_inventory"]
    _check((owner is None)==(inventory is None))
    if owner is not None:
        _check(type(owner) is str and "%" not in owner)
        address=IPv6Address(owner);_check(address in _ULA and str(address)==owner)
        inventory=_path(inventory,private=True)
    promotion=session["promotion"]
    if promotion is not None:
        _check(owner is not None and type(promotion) is dict and set(promotion)=={
            "baseline","baseline_key","candidate","candidate_key","owner_candidate_inventory"})
        promotion=(_path(promotion["baseline"],directory=True),_path(promotion["baseline_key"]),
                   _path(promotion["candidate"],directory=True),_path(promotion["candidate_key"]),
                   _path(promotion["owner_candidate_inventory"],private=True))
    return BenchProfile(value["host_platform"],root,baseline,baseline_sha,trusted,trusted_sha,cert,key,
                        ci,ci_sha,migration,bind,clients,lifetime,owner,inventory,promotion,recovery)
