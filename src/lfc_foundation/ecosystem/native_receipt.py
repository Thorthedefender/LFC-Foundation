"""Compact, independently signed native metadata from an exact verified test cohort.

The receipt is a release-signer attestation of one lane, not an OS signature or
a substitute for full host manifest/dependency/artifact verification. Native
clients need only their fixed lane identity, trusted public key and local
installed state to verify this advisory.
"""
from hashlib import sha256
from time import time
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey,Ed25519PublicKey
from ..security import SecretValue
from ..values import encode_canonical,decode_canonical,parse_id,parse_timestamp
from .manifest import (NATIVE,LANES,CHANNELS,HOSTS,NAME,VERSION,SHA,MAX_SIZE,
                       ReleaseError,verify_release,verify_compatibility)
from .offer import _native_version

DOMAIN=b"LFC-Ecosystem/native-offer/v1\0"
MAX_RECEIPT=4096
FIELDS=frozenset({"schema_version","profile","channel","host_platform","release_id","sequence",
    "created_epoch","expires_epoch","key_id","manifest_sha256","compatibility_sha256","lane",
    "identity","audience","platform","version","name","size","sha256","install_allowed"})


def _validate(data):
    if (type(data) is not dict or set(data)!=FIELDS or type(data["schema_version"]) is not int or
            data["schema_version"]!=1 or data["profile"]!="test" or data["install_allowed"] is not False or
            type(data["channel"]) is not str or data["channel"] not in CHANNELS or
            type(data["host_platform"]) is not str or data["host_platform"] not in HOSTS):
        raise ReleaseError("Invalid native receipt context.")
    parse_id(data["release_id"])
    if (type(data["sequence"]) is not int or not 1<=data["sequence"]<=2147483647 or
            type(data["created_epoch"]) is not int or type(data["expires_epoch"]) is not int or
            not 0<data["created_epoch"]<data["expires_epoch"]<=4102444800 or
            data["expires_epoch"]-data["created_epoch"]>7*86400):
        raise ReleaseError("Invalid receipt validity.")
    for field in ("key_id","manifest_sha256","compatibility_sha256","sha256"):
        if type(data[field]) is not str or not SHA.fullmatch(data[field]):
            raise ReleaseError("Invalid receipt digest.")
    lane=data["lane"]
    if type(lane) is not str or lane not in NATIVE:
        raise ReleaseError("Invalid receipt lane.")
    if ((data["identity"],data["audience"])!=NATIVE[lane] or data["platform"]!=LANES[lane][2] or
            type(data["version"]) is not str or not VERSION.fullmatch(data["version"]) or
            type(data["name"]) is not str or not NAME.fullmatch(data["name"]) or not data["name"].endswith("."+LANES[lane][1]) or
            type(data["size"]) is not int or not 0<data["size"]<=MAX_SIZE):
        raise ReleaseError("Invalid receipt artifact metadata.")
    return data


def _derived(data,raw,lane):
    if type(lane) is not str or lane not in NATIVE:raise ReleaseError("Unknown native lane.")
    row=next(r for r in data["artifacts"] if r["id"]==lane)
    # The full manifest permits millisecond times; round start up and end
    # down, never extend its validity in the compact seconds-only receipt.
    begin=parse_timestamp(data["created_at"]).timestamp()
    end=parse_timestamp(data["expires_at"]).timestamp()
    from math import ceil,floor
    return _validate({"schema_version":1,"profile":"test","channel":data["channel"],
        "host_platform":data["host_platform"],"release_id":data["release_id"],"sequence":data["sequence"],
        "created_epoch":ceil(begin),"expires_epoch":floor(end),"key_id":data["key_id"],
        "manifest_sha256":sha256(raw).hexdigest(),"compatibility_sha256":data["compatibility_sha256"],
        "lane":lane,"identity":row["native"]["identity"],"audience":row["native"]["audience"],
        "platform":row["platform"],"version":row["version"],"name":row["name"],"size":row["size"],
        "sha256":row["sha256"],"install_allowed":False})


def issue_receipt(raw,signature,compatibility,key,*,lane,channel,host_platform,profile,clock=time):
    if profile!="test" or type(key) is not SecretValue or len(key.reveal_bytes())!=32:
        raise ReleaseError("Disposable test release signer required.")
    private=Ed25519PrivateKey.from_private_bytes(key.reveal_bytes())
    public=private.public_key().public_bytes_raw()
    manifest=verify_release(raw,signature,public,channel=channel,host_platform=host_platform,clock=clock)
    verify_compatibility(compatibility,manifest)
    receipt=encode_canonical(_derived(manifest,raw,lane))
    return receipt,private.sign(DOMAIN+receipt)


def verify_receipt(raw,signature,public,*,lane,identity,platform,channel,host_platform,
                   installed_version,installed_sha256,minimum_sequence=0,clock=time):
    if (type(raw) is not bytes or not 0<len(raw)<=MAX_RECEIPT or type(signature) is not bytes or
            len(signature)!=64 or type(public) is not bytes or len(public)!=32):
        raise ReleaseError("Receipt size or trust invalid.")
    try:
        Ed25519PublicKey.from_public_bytes(public).verify(signature,DOMAIN+raw)
        data=_validate(decode_canonical(raw))
    except (InvalidSignature,ValueError,TypeError,KeyError) as exc:
        raise ReleaseError("Receipt signature or schema invalid.") from exc
    return verify_context(data,host_key_id=sha256(public).hexdigest(),lane=lane,identity=identity,platform=platform,
                          channel=channel,host_platform=host_platform,installed_version=installed_version,
                          installed_sha256=installed_sha256,minimum_sequence=minimum_sequence,clock=clock)


def verify_context(data,*,host_key_id,lane,identity,platform,channel,host_platform,
                   installed_version,installed_sha256,minimum_sequence=0,clock=time):
    if ((data["lane"],data["identity"],data["platform"],data["channel"],data["host_platform"],data["key_id"])!=
            (lane,identity,platform,channel,host_platform,host_key_id) or
            not data["created_epoch"]<=clock()<data["expires_epoch"]):
        raise ReleaseError("Receipt trust, scope or expiry mismatch.")
    installed=_native_version(installed_version);candidate=_native_version(data["version"])
    if (type(installed_sha256) is not str or not SHA.fullmatch(installed_sha256) or
            type(minimum_sequence) is not int or not 0<=minimum_sequence<=2147483647 or
            data["sequence"]<minimum_sequence or candidate<installed or
            (candidate==installed and data["sha256"]!=installed_sha256)):
        raise ReleaseError("Native release downgrade or version equivocation.")
    return {"status":"current" if candidate==installed else "update-available-test-only",
            "receipt":data,"artifact_downloaded":False,"install_allowed":False}


def verify_receipt_binding(receipt,manifest_raw,manifest):
    """Call after full host signature and compatibility verification."""
    if receipt!=_derived(manifest,manifest_raw,receipt["lane"]):
        raise ReleaseError("Receipt differs from exact signed cohort.")
    return True
