"""Fetch a complete reviewed TEST recovery candidate from the approved channel.

No host selection, update journal or database write here. Normal cache
staging is non-activating; the full receipts are copied into an isolated
private temporary candidate only after exact independently pinned review.
"""
from contextlib import contextmanager
from hashlib import sha256
from pathlib import Path
from tempfile import TemporaryDirectory

from lfc_foundation.ecosystem.engine import write_new
from lfc_foundation.ecosystem.manifest import MAX_MANIFEST,MAX_SIZE,ReleaseError
from lfc_foundation.release.artifacts import read_artifact
from .cache import GitHubBenchCache
from .github_source import Asset
from .operator_status import _locked
from .credential_migration_preview import _pins
from .recovery_generation_stage import V3_TARGET,V3_COMMITS,_candidate,stage,verify_staged
from .recovery_migration_preview import preview
from .generation_validation import _sha

LANES=("staff-windows","attendee-staff-android","owner-windows","owner-android")
RECEIPTS={**{lane+".offer.json":(16*1024,None) for lane in LANES},
          **{lane+".offer.ed25519":(64,64) for lane in LANES},
          **{lane+".offer.p256":(64,64) for lane in LANES},
          "native-p256-test-public-key.bin":(65,65)}


def _digest(raw):return sha256(raw).hexdigest()


def _require(ok):
    if not ok:raise ReleaseError("Exact complete reviewed recovery delivery required")


@contextmanager
def _complete_candidate(cache,expected_target,*,p256,p256_sha,policy,policy_sha,reader,pins,commits,verify_candidate):
    """Read approved release bytes into a private disjoint candidate; never activate."""
    _require(type(cache) is GitHubBenchCache and _sha(expected_target) and _sha(p256_sha)
             and type(p256) is bytes and len(p256)==65 and _digest(p256)==p256_sha
             and type(policy) is bytes and _sha(policy_sha) and _digest(policy)==policy_sha)
    status,path=cache.poll(expected_manifest_sha256=expected_target)
    _require(status in ("staged","current") and path is not None)
    # Release this existing cache lock before yielding to any host lease/update
    # lock acquisition. The snapshot is independently verified and private.
    with TemporaryDirectory(prefix="lfc-reviewed-recovery-delivery-",dir="/tmp") as td:
        candidate=Path(td)
        with _locked(cache.root/"cache.lock"):
            row=cache.state();_require(row is not None and row["manifest_sha256"]==expected_target and path==cache.releases/row["release"])
            manifest=cache._verified(path);_pins(manifest,pins)
            _require({r["id"]:r["source_commit"] for r in manifest["artifacts"]}==commits)
            assets=cache.source.release()
            def get(name,limit,exact=None):
                asset=assets.get(name)
                _require(type(asset) is Asset and 1<=asset.size<=limit and (exact is None or asset.size==exact))
                raw=cache.source.read(asset,limit)
                _require(type(raw) is bytes and len(raw)==asset.size and
                         (asset.digest is None or asset.digest=="sha256:"+_digest(raw)))
                return raw
            # A second approved-channel listing may have rotated. Its exact
            # manifest and signature must still equal the cached reviewed bytes.
            for name,limit in (("manifest.json",MAX_MANIFEST),("manifest.ed25519",64),("compatibility.json",MAX_MANIFEST)):
                raw=read_artifact(path,name,limit)
                _require(get(name,limit,len(raw))==raw)
                write_new(candidate/name,raw)
            for artifact in manifest["artifacts"]:
                raw=read_artifact(path,artifact["name"],MAX_SIZE)
                _require(len(raw)==artifact["size"] and _digest(raw)==artifact["sha256"])
                write_new(candidate/artifact["name"],raw)
            for name,(limit,exact) in RECEIPTS.items():write_new(candidate/name,get(name,limit,exact))
            evidence=get("ci-evidence.json",MAX_MANIFEST);signature=get("ci-evidence.ed25519",64,64)
            checked=verify_candidate(candidate,cache.key,cache.host,expected_target,p256,p256_sha,policy,policy_sha,evidence,signature,reader,cache.clock)
            _require(checked==manifest and cache.state()==row and cache._verified(path)==manifest)
        yield candidate,evidence,signature


@contextmanager
def complete_candidate(cache,expected_target,*,p256,p256_sha,policy,policy_sha,reader):
    # The original reviewed v3 path remains exact and independently pinned.
    with _complete_candidate(cache,expected_target,p256=p256,p256_sha=p256_sha,policy=policy,policy_sha=policy_sha,
                             reader=reader,pins=V3_TARGET,commits=V3_COMMITS,verify_candidate=_candidate) as snapshot:
        yield snapshot


def preview_cached(root,cache,expected_current,anchor,expected_target,*,p256,p256_sha,policy,policy_sha,reader):
    with complete_candidate(cache,expected_target,p256=p256,p256_sha=p256_sha,policy=policy,policy_sha=policy_sha,reader=reader) as (candidate,_,__):
        report=preview(root,cache.root,cache.key,cache.host,candidate,expected_current,anchor)
        return {**report,"delivery_manifest_sha256":expected_target,"delivery_verified":True}


def stage_cached(root,cache,expected_current,anchor,expected_target,expected_continuity,*,p256,p256_sha,policy,policy_sha,reader,confirm_test_generation=False):
    _require(confirm_test_generation is True and _sha(expected_continuity))
    with complete_candidate(cache,expected_target,p256=p256,p256_sha=p256_sha,policy=policy,policy_sha=policy_sha,reader=reader) as (candidate,evidence,signature):
        return stage(root,cache.root,cache.key,cache.host,candidate,expected_current,anchor,expected_target,expected_continuity,
                     p256=p256,p256_sha=p256_sha,policy=policy,policy_sha=policy_sha,evidence=evidence,evidence_signature=signature,
                     reader=reader,confirm_test_generation=True,clock=cache.clock)

def verify_cached(root,cache,expected_current,anchor,expected_target,expected_evidence,*,p256,p256_sha,policy,policy_sha,reader):
    """Reverify an exact inert generation from the complete approved channel."""
    _require(_sha(expected_evidence))
    with complete_candidate(cache,expected_target,p256=p256,p256_sha=p256_sha,policy=policy,policy_sha=policy_sha,reader=reader) as (candidate,evidence,signature):
        return verify_staged(root,cache.root,cache.key,cache.host,candidate,expected_current,anchor,expected_target,expected_evidence,
                             p256=p256,p256_sha=p256_sha,policy=policy,policy_sha=policy_sha,evidence=evidence,evidence_signature=signature,
                             reader=reader,clock=cache.clock)
