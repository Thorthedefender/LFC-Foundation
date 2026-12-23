"""Offline actual signed TEST candidate review/sign with disposable key and fake attempts."""
from copy import deepcopy
from datetime import datetime, timezone, timedelta
from hashlib import sha256
from pathlib import Path
from tempfile import TemporaryDirectory
import os
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT/"src"),str(ROOT/"scripts"),str(ROOT/"tests")]
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from lfc_foundation.ecosystem.manifest import ReleaseError, verify_release, sign_release, MAX_MANIFEST
from lfc_foundation.release.artifacts import read_artifact
from lfc_foundation.security import SecretValue
from lfc_foundation.values import encode_canonical, format_timestamp, new_id
from bench_update.cache import CHANNEL
from bench_update.ci_gate import verify_ci
from bench_update.ci_evidence import verify_candidate, prepare, sign, digest, _publish
from test_ci_gate import Reader, POLICY


def denied(action):
    try:
        action()
    except (ValueError, OSError):
        return
    raise AssertionError("Unsafe evidence operation accepted")


def run(source, trust):
    source = source.resolve()
    original_public = trust.read_bytes()
    original = read_artifact(source,"manifest.json",MAX_MANIFEST)
    data = verify_release(original,read_artifact(source,"manifest.ed25519",64),original_public,
                          channel=CHANNEL,host_platform="linux-armv7-cpython313")
    policy=encode_canonical(POLICY)
    verify_candidate(source,data["host_platform"],original_public,digest(original_public),policy,digest(policy),
                     digest(original),digest(original),True)
    source_hashes = {p.name:digest(p.read_bytes()) for p in source.iterdir() if p.is_file()}
    with TemporaryDirectory(prefix="lfc-ci-evidence-review-") as td:
        root=Path(td);candidate=root/"candidate";candidate.mkdir(mode=0o700)
        holder=root/"keys";holder.mkdir(mode=0o700)
        signer=Ed25519PrivateKey.generate();public=signer.public_key().public_bytes_raw()
        key=holder/"private";key.write_bytes(signer.private_bytes_raw());key.chmod(0o600)
        now=datetime.now(timezone.utc).replace(microsecond=0)
        metadata={**data,"key_id":digest(public),"release_id":new_id(),"approval_id":new_id(),
                  "created_at":format_timestamp(now),"expires_at":format_timestamp(now+timedelta(minutes=30))}
        manifest=encode_canonical(metadata);manifest_sha=digest(manifest)
        for row in data["artifacts"]:
            (candidate/row["name"]).write_bytes(read_artifact(source,row["name"],row["size"]))
        (candidate/"compatibility.json").write_bytes(read_artifact(source,"compatibility.json",MAX_MANIFEST))
        (candidate/"manifest.json").write_bytes(manifest)
        (candidate/"manifest.ed25519").write_bytes(sign_release(manifest,SecretValue(signer.private_bytes_raw()),profile="test"))
        # Only disposable metadata is newly signed; artifact bytes and supplied
        # source remain unchanged. Fake reader simulates a successful run/attempt.
        params=(candidate,metadata["host_platform"],public,digest(public),policy,digest(policy),manifest_sha,manifest_sha,True)
        runs=[{"workflow_id":42,"run_id":200,"attempt":1}]
        review=root/"review";out=root/"signed"
        loop=root/"loop";loop.symlink_to(loop.name)
        loop_params=(loop,*params[1:]);reader=Reader()
        try:
            prepare(*loop_params,runs,reader,review)
        except ReleaseError as error:
            assert str(error)=="Canonical local path unavailable"
        else:
            raise AssertionError("Symlink loop escaped canonical input checks")
        assert reader.calls==[]
        denied(lambda:prepare(*params,runs,Reader(),loop/"output"))

        for index,value in ((3,"0"*64),(5,"0"*64),(6,"0"*64),(7,"0"*64),(8,False)):
            wrong=list(params);wrong[index]=value;reader=Reader()
            denied(lambda:prepare(*wrong,runs,reader,review));assert reader.calls==[]
        for malformed in ([],[{"workflow_id":42,"run_id":200,"attempt":1,"extra":True}], [{"workflow_id":43,"run_id":200,"attempt":1}]):
            reader=Reader();denied(lambda:prepare(*params,malformed,reader,review));assert reader.calls==[]
        reader=Reader();reader.results["jobs"][0]["conclusion"]="failure"
        denied(lambda:prepare(*params,runs,reader,review));assert not review.exists()
        reader=Reader();evidence=prepare(*params,runs,reader,review)
        assert reader.calls==[("run",200,1),("jobs",200,1)]
        assert {p.name for p in review.iterdir()}=={"ci-evidence.json","owner-review.json"}
        assert not (review/"ci-evidence.ed25519").exists()
        prior={p.name:p.read_bytes() for p in review.iterdir()}
        # Direct atomic helper must also deny a destination appearing after preflight.
        racing=root/"racing-output";racing.mkdir()
        denied(lambda:_publish(racing,{"ci-evidence.json":b"never replace"}))
        assert racing.is_dir() and not any(racing.iterdir())
        denied(lambda:prepare(*params,runs,Reader(),review))
        assert {p.name:p.read_bytes() for p in review.iterdir()}==prior
        denied(lambda:sign(*params,review,"0"*64,key,Reader(),out))
        denied(lambda:sign(*params,review,digest(evidence),loop,Reader(),out))
        reader=Reader();reader.metadata["run_attempt"]=2
        denied(lambda:sign(*params,review,digest(evidence),key,reader,out))
        foreign=holder/"foreign";foreign.write_bytes(Ed25519PrivateKey.generate().private_bytes_raw());foreign.chmod(0o600)
        denied(lambda:sign(*params,review,digest(evidence),foreign,Reader(),out))
        key.chmod(0o644);denied(lambda:sign(*params,review,digest(evidence),key,Reader(),out));key.chmod(0o600)
        marker=review/"owner-review.json";marker.write_bytes(prior["owner-review.json"]+b" ")
        denied(lambda:sign(*params,review,digest(evidence),key,Reader(),out));marker.write_bytes(prior["owner-review.json"])
        sigfile=candidate/"manifest.ed25519";signature=sigfile.read_bytes()
        sigfile.write_bytes(bytes([signature[0]^1])+signature[1:])
        denied(lambda:sign(*params,review,digest(evidence),key,Reader(),out));sigfile.write_bytes(signature)
        assert not out.exists()
        reader=Reader();assert sign(*params,review,digest(evidence),key,reader,out)==digest(evidence)
        assert reader.calls==[("run",200,1),("jobs",200,1)]
        assert {p.name for p in out.iterdir()}=={"ci-evidence.json","ci-evidence.ed25519"}
        assert verify_ci(policy,(out/"ci-evidence.json").read_bytes(),(out/"ci-evidence.ed25519").read_bytes(),public,manifest,Reader())
        assert all(p.stat().st_mode & 0o777==0o600 for p in out.iterdir())
        denied(lambda:sign(*params,review,digest(evidence),key,Reader(),out))
        assert all(signer.private_bytes_raw() not in p.read_bytes() for p in out.iterdir())
    assert {p.name:digest(p.read_bytes()) for p in source.iterdir() if p.is_file()}==source_hashes
    print("Actual exact signed ARM313 input; disposable test signed evidence, fake CI metadata checks, reviewed digest, denial, private atomic output and gate interoperability passed. No real run or key used.")


if __name__=="__main__":
    run(*(Path(p).resolve() for p in sys.argv[1:]))
