"""Explicit platform-compatible P-256 companion signatures over the same receipt.

Host release manifests remain Ed25519. The separately provisioned native
P-256 trust point and expected host key ID are explicit, never inferred from
an incoming offer and never negotiated as a fallback.
"""
from time import time
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes,serialization
from cryptography.hazmat.primitives.asymmetric import ec,utils
from ..security import SecretValue
from ..values import decode_canonical
from .manifest import ReleaseError,verify_release,verify_compatibility,SHA
from .native_receipt import MAX_RECEIPT,verify_receipt,verify_receipt_binding,_validate,verify_context

DOMAIN=b"LFC-Ecosystem/native-offer-p256/v1\0"
ORDER=int("ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551",16)


def public_point(key):
    if not isinstance(key,ec.EllipticCurvePrivateKey) or not isinstance(key.curve,ec.SECP256R1):
        raise ReleaseError("P-256 test key required.")
    return key.public_key().public_bytes(serialization.Encoding.X962,serialization.PublicFormat.UncompressedPoint)


def issue_p256_signature(receipt,ed_signature,ed_public,manifest_raw,manifest_signature,compatibility,
                         key,*,lane,channel,host_platform,profile,clock=time):
    if profile!="test":raise ReleaseError("Test-only companion signature required.")
    public_point(key)
    manifest=verify_release(manifest_raw,manifest_signature,ed_public,channel=channel,host_platform=host_platform,clock=clock)
    verify_compatibility(compatibility,manifest)
    row=next((r for r in manifest["artifacts"] if r["id"]==lane and r["native"] is not None),None)
    if row is None:raise ReleaseError("Unknown native receipt lane.")
    verified=verify_receipt(receipt,ed_signature,ed_public,lane=lane,identity=row["native"]["identity"],platform=row["platform"],
        channel=channel,host_platform=host_platform,installed_version=row["version"],installed_sha256=row["sha256"],
        minimum_sequence=manifest["sequence"],clock=clock)
    verify_receipt_binding(verified["receipt"],manifest_raw,manifest)
    r,s=utils.decode_dss_signature(key.sign(DOMAIN+receipt,ec.ECDSA(hashes.SHA256())))
    return r.to_bytes(32,"big")+min(s,ORDER-s).to_bytes(32,"big")


def verify_p256_receipt(raw,signature,public,*,host_key_id,lane,identity,platform,channel,host_platform,
                        installed_version,installed_sha256,minimum_sequence=0,clock=time):
    if (type(raw) is not bytes or not 0<len(raw)<=MAX_RECEIPT or type(signature) is not bytes or len(signature)!=64 or
            type(public) is not bytes or len(public)!=65 or public[0]!=4 or
            type(host_key_id) is not str or not SHA.fullmatch(host_key_id)):
        raise ReleaseError("Companion receipt trust/size invalid.")
    r,s=int.from_bytes(signature[:32],"big"),int.from_bytes(signature[32:],"big")
    if not 0<r<ORDER or not 0<s<=ORDER//2:
        raise ReleaseError("Noncanonical P-256 receipt signature.")
    try:
        key=ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(),public)
        key.verify(utils.encode_dss_signature(r,s),DOMAIN+raw,ec.ECDSA(hashes.SHA256()))
        data=_validate(decode_canonical(raw))
    except (InvalidSignature,ValueError,TypeError,KeyError) as exc:
        raise ReleaseError("Companion receipt signature or schema invalid.") from exc
    return verify_context(data,host_key_id=host_key_id,lane=lane,identity=identity,platform=platform,channel=channel,
        host_platform=host_platform,installed_version=installed_version,installed_sha256=installed_sha256,
        minimum_sequence=minimum_sequence,clock=clock)


def check_p256_metadata(source,public,**context):
    """Fetch only the fixed lane receipt and companion signature, no executable."""
    from .transport import FixedTlsSource
    from .manifest import NATIVE
    lane=context.get("lane")
    if (type(source) is not FixedTlsSource or context.get("channel")!=source.channel or
            type(lane) is not str or lane not in NATIVE):
        raise ReleaseError("Explicit fixed native update metadata source required.")
    raw=source.fetch(lane+".offer.json",MAX_RECEIPT)
    signature=source.fetch(lane+".offer.p256",64)
    return verify_p256_receipt(raw,signature,public,**context)
