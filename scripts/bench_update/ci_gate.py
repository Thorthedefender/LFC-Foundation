"""Independently pinned CI approval policy and signed manifest-specific run evidence.

Only fixed-repository read-only GitHub run/attempt/job queries. An empty policy,
unsigned/stale/mismatched evidence, missing jobs or API failure denies activation.
"""
from hashlib import sha256
import json
import re

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from lfc_foundation.values import decode_canonical
from lfc_foundation.ecosystem.manifest import MAX_MANIFEST, ReleaseError
from lfc_foundation.release.artifacts import read_artifact
from .github_source import REPO, Asset, SourceError, GitHubReleaseSource, _binary, unique

DOMAIN=b"LFC-Bench-CI-evidence/v1\0"
ACTIONS=f"https://api.github.com/repos/{REPO}/actions/runs/"
PATH=re.compile(r"\.github/workflows/[A-Za-z0-9_.-]{1,96}\.ya?ml")
JOB=re.compile(r"[A-Za-z0-9][A-Za-z0-9 /_.:()\[\]-]{0,119}")
SHA=re.compile(r"[a-f0-9]{40}")
SAFE_ID=2**53-1

def _id(value):
    if type(value) is not int or not 1<=value<=SAFE_ID:
        raise ReleaseError("CI identifier invalid")
    return value

def _policy(raw):
    data=decode_canonical(raw)
    if (type(data) is not dict or set(data)!={"schema_version","repository","workflows"} or
            type(data["schema_version"]) is not int or data["schema_version"]!=1 or data["repository"]!=REPO or
            type(data["workflows"]) is not list or not 1<=len(data["workflows"])<=16):
        raise ReleaseError("Explicit nonempty owner CI allowlist required")
    by_id={}
    for row in data["workflows"]:
        if type(row) is not dict or set(row)!={"workflow_id","path","head_sha","required_jobs"}:
            raise ReleaseError("Invalid CI workflow policy")
        wid=_id(row["workflow_id"])
        jobs=row["required_jobs"]
        if (wid in by_id or type(row["path"]) is not str or not PATH.fullmatch(row["path"]) or
                type(row["head_sha"]) is not str or not SHA.fullmatch(row["head_sha"]) or
                type(jobs) is not list or not 1<=len(jobs)<=64 or
                any(type(job) is not str or not JOB.fullmatch(job) for job in jobs) or len(set(jobs))!=len(jobs)):
            raise ReleaseError("Invalid CI allowlist entry")
        by_id[wid]=row
    return by_id

class ReadOnlyActions:
    """Fetch only the fixed repo's explicit run attempt and job list; never mutate."""
    def __init__(self):
        self.transport=GitHubReleaseSource()
    def _get(self,url):
        try:
            with self.transport._open(url,"application/vnd.github+json") as response:
                if response.headers.get_content_type()!="application/json":
                    raise SourceError("Unexpected Actions metadata")
                return json.loads(_binary(response,512*1024),object_pairs_hook=unique)
        except (OSError,ValueError):
            raise SourceError("Actions metadata unavailable") from None
    def run(self,run,attempt):
        return self._get(ACTIONS+str(_id(run))+"/attempts/"+str(_id(attempt)))
    def jobs(self,run,attempt):
        return self._get(ACTIONS+str(_id(run))+"/attempts/"+str(_id(attempt))+"/jobs?per_page=100")

def verify_ci(policy_raw,evidence,signature,key,manifest_raw,reader):
    """Validate owner-local policy, signed binding to exact manifest, and live read-only CI results."""
    if any(type(x) is not bytes or not 1<=len(x)<=MAX_MANIFEST for x in (policy_raw,evidence,manifest_raw)):
        raise ReleaseError("CI metadata size denied")
    _policy(policy_raw)
    if type(signature) is not bytes or len(signature)!=64 or type(key) is not bytes or len(key)!=32:
        raise ReleaseError("Invalid CI trust evidence")
    try:Ed25519PublicKey.from_public_bytes(key).verify(signature,DOMAIN+evidence)
    except (InvalidSignature,ValueError,TypeError):raise ReleaseError("CI evidence signature denied") from None
    return validate_ci_metadata(policy_raw,evidence,manifest_raw,reader)

def validate_ci_metadata(policy_raw,evidence,manifest_raw,reader):
    """Read-only metadata validation, not signed CI authorization or proof of job inputs."""
    if any(type(x) is not bytes or not 1<=len(x)<=MAX_MANIFEST for x in (policy_raw,evidence,manifest_raw)):
        raise ReleaseError("CI metadata size denied")
    allowed=_policy(policy_raw)
    proof=decode_canonical(evidence)
    if (type(proof) is not dict or set(proof)!={"schema_version","manifest_sha256","policy_sha256","runs"} or
            type(proof["schema_version"]) is not int or proof["schema_version"]!=1 or
            proof["manifest_sha256"]!=sha256(manifest_raw).hexdigest() or
            proof["policy_sha256"]!=sha256(policy_raw).hexdigest() or
            type(proof["runs"]) is not list or len(proof["runs"])!=len(allowed)):
        raise ReleaseError("CI evidence does not bind exact release/policy")
    seen=set();run_ids=set()
    # Check entire evidence shape before making any external requests.
    for row in proof["runs"]:
        if type(row) is not dict or set(row)!={"workflow_id","run_id","attempt"}:
            raise ReleaseError("Invalid CI evidence run")
        wid,run,attempt=(_id(row[k]) for k in ("workflow_id","run_id","attempt"))
        if wid not in allowed or wid in seen or run in run_ids:raise ReleaseError("Unexpected CI run")
        seen.add(wid);run_ids.add(run)
    for row in proof["runs"]:
        wid,run,attempt=(row[k] for k in ("workflow_id","run_id","attempt"))
        expected=allowed[wid];metadata=reader.run(run,attempt)
        if (type(metadata) is not dict or _id(metadata.get("id"))!=run or _id(metadata.get("workflow_id"))!=wid or
                _id(metadata.get("run_attempt"))!=attempt or metadata.get("head_sha")!=expected["head_sha"] or
                metadata.get("path")!=expected["path"] or metadata.get("event")!="workflow_dispatch" or
                metadata.get("status")!="completed" or metadata.get("conclusion")!="success" or
                type(metadata.get("head_repository")) is not dict or metadata["head_repository"].get("full_name")!=REPO):
            raise ReleaseError("Approved CI run attempt not successful or exact")
        outcome=reader.jobs(run,attempt)
        if (type(outcome) is not dict or type(outcome.get("jobs")) is not list or
                type(outcome.get("total_count")) is not int or not 1<=outcome["total_count"]==len(outcome["jobs"])<=100):
            raise ReleaseError("Incomplete CI job evidence")
        good=set();job_names=set()
        for job in outcome["jobs"]:
            if (type(job) is not dict or type(job.get("name")) is not str or job["name"] in job_names or
                    _id(job.get("run_id"))!=run or job.get("head_sha")!=expected["head_sha"] or
                    ("run_attempt" in job and _id(job["run_attempt"])!=attempt)):
                raise ReleaseError("Unexpected or duplicate CI job")
            job_names.add(job["name"])
            if job.get("status")=="completed" and job.get("conclusion")=="success":good.add(job["name"])
        if not set(expected["required_jobs"])<=good:
            raise ReleaseError("Required CI job did not pass")
    return True

def read_verified_ci(cache,policy_raw,reader):
    """Check the exact staged signed manifest and release-specific CI evidence assets."""
    row=cache.state()
    if row is None:raise ReleaseError("No verified bench stage")
    stage=cache.releases/row["release"]
    cache._verified(stage)
    manifest=read_artifact(stage,"manifest.json",MAX_MANIFEST)
    digest=sha256(manifest).hexdigest()
    if digest!=row["manifest_sha256"]:raise ReleaseError("Staged manifest changed")
    assets=cache.source.release()
    def get(name,limit,exact=None):
        asset=assets.get(name)
        if type(asset) is not Asset or not 1<=asset.size<=limit or (exact is not None and asset.size!=exact):
            raise ReleaseError("Missing signed CI evidence asset")
        raw=cache.source.read(asset,limit)
        if len(raw)!=asset.size or (asset.digest is not None and asset.digest!="sha256:"+sha256(raw).hexdigest()):
            raise ReleaseError("CI evidence asset integrity denied")
        return raw
    evidence=get("ci-evidence.json",MAX_MANIFEST)
    signature=get("ci-evidence.ed25519",64,64)
    verify_ci(policy_raw,evidence,signature,cache.key,manifest,reader)
    return digest
