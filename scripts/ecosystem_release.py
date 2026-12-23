"""Assemble and independently verify a signed TEST-only ecosystem release directory."""
from argparse import ArgumentParser
from hashlib import sha256
from pathlib import Path
from datetime import datetime,timezone,timedelta
import json,os,tempfile
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.asymmetric import ec
from build import ROOT
from lfc_foundation.security import SecretValue
from lfc_foundation.values import new_id,format_timestamp
from lfc_foundation.ecosystem.manifest import LANES,build_release,sign_release,verify_release,verify_artifacts,compatibility_evidence,verify_compatibility
from lfc_foundation.ecosystem.engine import protected_dir,write_new,sync_dir
from lfc_foundation.ecosystem.compatibility import verify_service_runtime_pins
from lfc_foundation.ecosystem.manifest import parse_release
from lfc_foundation.ecosystem.native import verify_native_offer
from lfc_foundation.ecosystem.native_receipt import issue_receipt,verify_receipt,verify_receipt_binding,MAX_RECEIPT
from lfc_foundation.ecosystem.native_p256 import public_point,issue_p256_signature,verify_p256_receipt
from lfc_foundation.release.artifacts import MAX_ARTIFACT,read_artifact
from bench_update.test_signing import read_test_signer
from bench_update.atomic_publish import publish_no_replace
from bench_update.reviewed_adapter import recipe_checks,projection,declaration


def _recipe(recipe):
    spec=json.loads(recipe.read_text())
    if type(spec) is not dict or set(spec) not in ({"components","checks"},{"components","checks","connected_adapter"}) or set(spec["components"])!=set(LANES):raise ValueError("Exact component recipe and evidence required.")
    for entry in spec["components"].values():
        if type(entry) is not dict or set(entry)!={"file","sha256","version","source_commit"}:raise ValueError("Exact independent file and hash required.")
    recipe_checks(spec["checks"],spec.get("connected_adapter"))
    return spec

def _assemble(spec,output,channel,host,sequence,signers=None):
    output=protected_dir(output.absolute())
    components={}
    for lane,entry in spec["components"].items():
        if type(entry) is not dict or set(entry)!={"file","sha256","version","source_commit"}:raise ValueError("Exact independent file and hash required.")
        source=Path(entry["file"]).absolute();raw=read_artifact(source.parent,source.name,MAX_ARTIFACT)
        if sha256(raw).hexdigest()!=entry["sha256"]:raise ValueError("Recipe artifact differs from reviewed bytes.")
        write_new(output/source.name,raw)
        components[lane]={"name":source.name,"version":entry["version"],"source_commit":entry["source_commit"]}
    evidence=compatibility_evidence(output,components,recipe_checks(spec["checks"],spec.get("connected_adapter")))
    private,companion=signers if signers is not None else (Ed25519PrivateKey.generate(),ec.generate_private_key(ec.SECP256R1()))
    public=private.public_key().public_bytes_raw()
    moment=datetime.now(timezone.utc).replace(microsecond=0)
    raw=build_release(output,release_id=new_id(),sequence=sequence,channel=channel,approval_id=new_id(),created_at=format_timestamp(moment),
        expires_at=format_timestamp(moment+timedelta(days=1)),host_platform=host,public_key=public,compatibility_sha256=sha256(evidence).hexdigest(),components=components)
    parsed=parse_release(raw)
    verify_service_runtime_pins(output,parsed)
    validated=verify_compatibility(evidence,parsed)
    if declaration(validated) is not None:projection(output,parsed,validated)
    signature=sign_release(raw,SecretValue(private.private_bytes_raw()),profile="test")
    write_new(output/"native-p256-test-public-key.bin",public_point(companion))
    for lane in ("staff-windows","attendee-staff-android","owner-windows","owner-android"):
        receipt,receipt_signature=issue_receipt(raw,signature,evidence,SecretValue(private.private_bytes_raw()),lane=lane,channel=channel,host_platform=host,profile="test")
        companion_signature=issue_p256_signature(receipt,receipt_signature,public,raw,signature,evidence,companion,lane=lane,channel=channel,host_platform=host,profile="test")
        write_new(output/(lane+".offer.json"),receipt);write_new(output/(lane+".offer.ed25519"),receipt_signature)
        write_new(output/(lane+".offer.p256"),companion_signature)
    write_new(output/"manifest.json",raw);write_new(output/"manifest.ed25519",signature);write_new(output/"compatibility.json",evidence);write_new(output/"test-public-key.bin",public)
    # Private keys are never written to the candidate. Test metadata is not actual Thor approval.
    data=verify_release(raw,signature,public,channel=channel,host_platform=host)
    verify_artifacts(output,data);verify_compatibility(evidence,data)
    return data["release_id"],sha256(raw).hexdigest()


def assemble(recipe,output,channel,host,sequence,*,test_ed25519_key=None,test_ed25519_public_sha256=None,
             test_p256_key=None,test_p256_public_sha256=None):
    output=output.absolute()
    recipe=recipe.absolute()
    if output.exists() or output.is_symlink():raise ValueError("New output directory required.")
    spec=_recipe(recipe)
    inputs=(test_ed25519_key,test_ed25519_public_sha256,test_p256_key,test_p256_public_sha256)
    signers=None
    if any(value is not None for value in inputs):
        if channel!="bench-fixture-test" or not all(value is not None for value in inputs):
            raise ValueError("Stable signing requires both explicitly pinned TEST signers and the bench-fixture-test channel.")
        # Keys must live outside the source tree, recipe directory, original
        # component directories, and destination. Capture the reviewed recipe
        # once; it is not reread after the private key admission check.
        forbidden=[ROOT,recipe.parent,recipe.resolve(strict=True).parent,output]
        forbidden.extend(Path(entry["file"]).absolute().parent for entry in spec["components"].values())
        ed=read_test_signer(test_ed25519_key,test_ed25519_public_sha256,forbidden=forbidden)
        p256=read_test_signer(test_p256_key,test_p256_public_sha256,kind="p256",forbidden=forbidden)
        if (Path(test_ed25519_key).absolute()==Path(test_p256_key).absolute()
                or ed.private_bytes_raw()==p256.private_numbers().private_value.to_bytes(32,"big")):
            raise ValueError("Independent distinct TEST signing keys required.")
        signers=(ed,p256)
    with tempfile.TemporaryDirectory(prefix=".lfc-release-",dir=output.parent) as temp:
        stage=Path(temp);identity,digest=_assemble(spec,stage,channel,host,sequence,signers)
        verify(stage,stage/"test-public-key.bin",channel,host,require_native_receipts=True,p256_key=stage/"native-p256-test-public-key.bin",require_p256=True)
        sync_dir(stage);publish_no_replace(stage,output)
    print("Signed TEST-only coordinated candidate",identity,"SHA-256",digest,"; explicit public trust and no installation.")


def verify(directory,public_key,channel,host,require_native_receipts=False,p256_key=None,require_p256=False):
    directory=directory.absolute();public=public_key.read_bytes();raw=read_artifact(directory,"manifest.json",128*1024)
    sig=read_artifact(directory,"manifest.ed25519",64);evidence=read_artifact(directory,"compatibility.json",128*1024)
    result=verify_release(raw,sig,public,channel=channel,host_platform=host)
    verify_artifacts(directory,result);validated=verify_compatibility(evidence,result);verify_service_runtime_pins(directory,result)
    if declaration(validated) is not None:projection(directory,result,validated)
    from time import time
    lanes=("staff-windows","attendee-staff-android","owner-windows","owner-android")
    receipt_names=[lane+extension for lane in lanes for extension in (".offer.json",".offer.ed25519")]
    found=[name for name in receipt_names if (directory/name).exists() or (directory/name).is_symlink()]
    if len(found) not in (0,len(receipt_names)) or (require_native_receipts and not found):
        raise ValueError("Incomplete native receipt set.")
    pnames=[lane+".offer.p256" for lane in lanes]+["native-p256-test-public-key.bin"]
    pfound=[name for name in pnames if (directory/name).exists() or (directory/name).is_symlink()]
    if len(pfound) not in (0,len(pnames)) or (require_p256 and not pfound) or (pfound and (not found or p256_key is None)):
        raise ValueError("Complete companion lane and independent trusted key required.")
    ppublic=p256_key.read_bytes() if pfound else None
    if pfound and ppublic!=read_artifact(directory,"native-p256-test-public-key.bin",65):
        raise ValueError("Companion key differs from independently supplied trust.")
    for lane in ("staff-windows","attendee-staff-android","owner-windows","owner-android"):
        row=next(r for r in result["artifacts"] if r["id"]==lane)
        native=verify_native_offer(directory,raw,sig,public,evidence,lane=lane,identity=row["native"]["identity"],platform=row["platform"],channel=channel,host_platform=host,clock=time)
        assert native["install_allowed"] is False
        if not found:continue
        offer=verify_receipt(read_artifact(directory,lane+".offer.json",MAX_RECEIPT),read_artifact(directory,lane+".offer.ed25519",64),public,
            lane=lane,identity=row["native"]["identity"],platform=row["platform"],channel=channel,host_platform=host,
            installed_version=row["version"],installed_sha256=row["sha256"],minimum_sequence=result["sequence"])
        verify_receipt_binding(offer["receipt"],raw,result)
        assert offer["status"]=="current" and offer["install_allowed"] is False
        if pfound:
            companion=verify_p256_receipt(read_artifact(directory,lane+".offer.json",MAX_RECEIPT),read_artifact(directory,lane+".offer.p256",64),ppublic,
                host_key_id=result["key_id"],lane=lane,identity=row["native"]["identity"],platform=row["platform"],channel=channel,host_platform=host,
                installed_version=row["version"],installed_sha256=row["sha256"],minimum_sequence=result["sequence"])
            if companion!=offer:raise ValueError("Companion receipt mismatch.")
    print("Verified signed exact seven-repository test artifact set and four noninstalling client lanes; native receipts:", "verified" if found else "historical manifest-only", "; P-256 companion:", "verified" if pfound else "not present")


if __name__=="__main__":
    p=ArgumentParser(description=__doc__);sub=p.add_subparsers(dest="command",required=True)
    a=sub.add_parser("assemble");a.add_argument("--recipe",type=Path,required=True);a.add_argument("--output",type=Path,required=True);a.add_argument("--sequence",type=int,required=True)
    a.add_argument("--test-ed25519-key",type=Path);a.add_argument("--test-ed25519-public-sha256");a.add_argument("--test-p256-key",type=Path);a.add_argument("--test-p256-public-sha256")
    b=sub.add_parser("verify");b.add_argument("--directory",type=Path,required=True);b.add_argument("--trusted-test-public-key",type=Path,required=True);b.add_argument("--require-native-receipts",action="store_true");b.add_argument("--trusted-native-p256-public-key",type=Path);b.add_argument("--require-p256",action="store_true")
    for c in (a,b):c.add_argument("--channel",choices=("development-test","bench-fixture-test"),required=True);c.add_argument("--host-platform",choices=("linux-x86_64-cpython312","linux-armv7-cpython312","linux-aarch64-cpython312","linux-armv7-cpython313"),required=True)
    args=p.parse_args()
    if args.command=="assemble":assemble(args.recipe,args.output,args.channel,args.host_platform,args.sequence,
        test_ed25519_key=args.test_ed25519_key,test_ed25519_public_sha256=args.test_ed25519_public_sha256,
        test_p256_key=args.test_p256_key,test_p256_public_sha256=args.test_p256_public_sha256)
    else:verify(args.directory,args.trusted_test_public_key,args.channel,args.host_platform,args.require_native_receipts,args.trusted_native_p256_public_key,args.require_p256)
