"""Strict, canonical, signed seven-repository ecosystem *test* release manifest."""
from hashlib import sha256
from pathlib import Path
from types import MappingProxyType
from time import time
import re
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey,Ed25519PublicKey
from ..security import SecretValue
from ..values import encode_canonical,decode_canonical,parse_id,parse_timestamp
from ..release.artifacts import read_artifact,ReleaseError

DOMAIN=b"LFC-Ecosystem/test-release/v1\0"
SHA=re.compile(r"[a-f0-9]{64}")
COMMIT=re.compile(r"[a-f0-9]{40}")
VERSION=re.compile(r"0\.1\.0-dev\.(?:0|[1-9][0-9]{0,5})")
NAME=re.compile(r"[a-zA-Z0-9][a-zA-Z0-9_.-]{0,126}")
CHANNELS={"development-test","bench-fixture-test"}
HOSTS={"linux-x86_64-cpython312","linux-armv7-cpython312","linux-aarch64-cpython312","linux-armv7-cpython313"}
MAX_SIZE=64*1024*1024
MAX_MANIFEST=128*1024
# Exactly one current deployment candidate lane per component; the legacy Foundation
# library pair is a separate immutable compatibility dependency, never a host runtime.
LANES=MappingProxyType({
    "foundation-core":("LFC-Foundation","pyz","python-3.12"),
    "foundation-shared":("LFC-Foundation","zip","portable"),
    "foundation-legacy-core":("LFC-Foundation","pyz","python-3.12"),
    "foundation-legacy-shared":("LFC-Foundation","zip","portable"),
    "staff-service":("LFC-Staff-System","pyz","python-3.12"),
    "registration-service":("LFC-Reg-System","pyz","python-3.12"),
    "website-service":("LFC-Website","pyz","python-3.12"),
    "owner-service":("LFC-Thor-Master-Control-Panel","pyz","python-3.12"),
    "staff-windows":("LFC-Windows","exe","windows-x64"),
    "attendee-staff-android":("LFC-Android","apk","android-api26"),
    "owner-windows":("LFC-Thor-Master-Control-Panel","exe","windows-x64"),
    "owner-android":("LFC-Thor-Master-Control-Panel","apk","android-api26"),
})
NATIVE=MappingProxyType({
    "staff-windows":("lfc-windows-staff","staff-only"),
    "attendee-staff-android":("lfc.android","attendee-and-staff"),
    "owner-windows":("lfc-owner-windows","owner-only"),
    "owner-android":("lfc.owner.android","owner-only"),
})

def native_metadata(lane):
    if lane not in NATIVE:return None
    identity,audience=NATIVE[lane]
    return {"identity":identity,"audience":audience,"os_signature":"not-approved-test-manifest-only"}

DEPS=MappingProxyType({
    "foundation-core":(),"foundation-shared":("foundation-core",),
    "foundation-legacy-core":(),"foundation-legacy-shared":("foundation-legacy-core",),
    "staff-service":("foundation-core",),"registration-service":("foundation-core","staff-service"),
    "website-service":("foundation-legacy-core","staff-service","registration-service"),
    "owner-service":("foundation-core","staff-service","registration-service"),
    "staff-windows":("foundation-legacy-shared","staff-service","registration-service"),
    "attendee-staff-android":("foundation-legacy-shared","staff-service","registration-service","website-service"),
    "owner-windows":("owner-service",),"owner-android":("owner-service",)
})


def dependencies(lane,rows):
    """Website21 moved to the common independently pinned runtime.

    Existing signed Website20-and-earlier manifests keep their original graph;
    newer Website releases must bind Foundation core, not the presentation-only
    legacy pair. Actual service ZIP pins are separately verified before staging.
    """
    if lane=="website-service":
        version=rows[lane]["version"]
        if type(version) is not str or not VERSION.fullmatch(version):raise ReleaseError("Invalid Website version.")
        if int(version.rsplit(".",1)[1])>=21:
            return ("foundation-core","staff-service","registration-service")
    return DEPS[lane]


def _match(pattern,value):return type(value) is str and pattern.fullmatch(value) is not None


def _validate(value):
    fields={"schema_version","profile","channel","approval_id","release_id","sequence","created_at","expires_at","host_platform","key_id","compatibility_sha256","artifacts"}
    if type(value) is not dict or set(value)!=fields or type(value["schema_version"]) is not int or value["schema_version"]!=1 or value["profile"]!="test" or value["channel"] not in CHANNELS or value["host_platform"] not in HOSTS:
        raise ReleaseError("Invalid isolated release context.")
    parse_id(value["approval_id"]);parse_id(value["release_id"])
    if type(value["sequence"]) is not int or not 1<=value["sequence"]<=2147483647 or not _match(SHA,value["key_id"]) or not _match(SHA,value["compatibility_sha256"]):raise ReleaseError("Invalid release identity.")
    begin=parse_timestamp(value["created_at"]);end=parse_timestamp(value["expires_at"])
    if not 0<(end-begin).total_seconds()<=7*86400:raise ReleaseError("Invalid release validity.")
    artifacts=value["artifacts"]
    if type(artifacts) is not list or len(artifacts)!=len(LANES):raise ReleaseError("Incomplete seven-repository set.")
    observed={};names=set()
    for row in artifacts:
        if type(row) is not dict or set(row)!={"id","repository","version","source_commit","name","platform","size","sha256","dependencies","native"}:raise ReleaseError("Invalid artifact fields.")
        lane=row["id"]
        if type(lane) is not str or lane not in LANES or lane in observed:raise ReleaseError("Invalid artifact lane.")
        repository,extension,platform=LANES[lane]
        if row["native"]!=native_metadata(lane):raise ReleaseError("Native identity/audience mismatch.")
        if (row["repository"]!=repository or row["platform"]!=platform or not _match(VERSION,row["version"]) or not _match(COMMIT,row["source_commit"]) or not _match(NAME,row["name"]) or
            not row["name"].endswith("."+extension) or row["name"] in names or not _match(SHA,row["sha256"]) or type(row["size"]) is not int or not 0<row["size"]<=MAX_SIZE or type(row["dependencies"]) is not list):
            raise ReleaseError("Invalid artifact metadata.")
        observed[lane]=row;names.add(row["name"])
    if set(observed)!=set(LANES):raise ReleaseError("Missing artifact lane.")
    for lane,row in observed.items():
        expected=[{"id":dep,"sha256":observed[dep]["sha256"]} for dep in dependencies(lane,observed)]
        if row["dependencies"]!=expected:raise ReleaseError("Exact dependency pin mismatch.")
    for first,second in (("foundation-core","foundation-shared"),("foundation-legacy-core","foundation-legacy-shared")):
        if (observed[first]["version"],observed[first]["source_commit"])!=(observed[second]["version"],observed[second]["source_commit"]):raise ReleaseError("Foundation pair mismatch.")
    return value


def build_release(root,*,release_id,sequence,channel,approval_id,created_at,expires_at,host_platform,public_key,compatibility_sha256,components):
    if type(public_key) is not bytes or len(public_key)!=32 or type(components) is not dict or set(components)!=set(LANES):raise ReleaseError("Exact artifact metadata required.")
    rows={}
    for lane,(repository,_,platform) in LANES.items():
        spec=components[lane]
        if type(spec) is not dict or set(spec)!={"name","version","source_commit"} or not _match(NAME,spec["name"]):raise ReleaseError("Invalid component specification.")
        raw=read_artifact(Path(root),spec["name"],MAX_SIZE)
        rows[lane]={"id":lane,"repository":repository,"version":spec["version"],"source_commit":spec["source_commit"],"name":spec["name"],"platform":platform,"size":len(raw),"sha256":sha256(raw).hexdigest(),"dependencies":[],"native":native_metadata(lane)}
    for lane,row in rows.items():row["dependencies"]=[{"id":dep,"sha256":rows[dep]["sha256"]} for dep in dependencies(lane,rows)]
    return encode_canonical(_validate({"schema_version":1,"profile":"test","channel":channel,"approval_id":approval_id,"release_id":release_id,"sequence":sequence,"created_at":created_at,"expires_at":expires_at,"host_platform":host_platform,"key_id":sha256(public_key).hexdigest(),"compatibility_sha256":compatibility_sha256,"artifacts":list(rows.values())}))


def parse_release(raw):
    try:
        if type(raw) is not bytes or len(raw)>MAX_MANIFEST:raise ReleaseError("Invalid manifest size.")
        return _validate(decode_canonical(raw))
    except (TypeError,ValueError,KeyError) as error:raise ReleaseError("Invalid canonical ecosystem manifest.") from error


def sign_release(raw,key,*,profile):
    data=parse_release(raw)
    if profile!="test" or type(key) is not SecretValue or len(key.reveal_bytes())!=32:raise ReleaseError("Disposable test signing key required.")
    private=Ed25519PrivateKey.from_private_bytes(key.reveal_bytes())
    if sha256(private.public_key().public_bytes_raw()).hexdigest()!=data["key_id"]:raise ReleaseError("Signing key mismatch.")
    return private.sign(DOMAIN+raw)


def verify_release(raw,signature,public_key,*,channel,host_platform,clock=time,known_good=False):
    data=parse_release(raw)
    if (type(signature) is not bytes or len(signature)!=64 or type(public_key) is not bytes or len(public_key)!=32 or type(known_good) is not bool or
        data["key_id"]!=sha256(public_key).hexdigest() or data["channel"]!=channel or data["host_platform"]!=host_platform):
        raise ReleaseError("Release trust/channel/platform mismatch.")
    try:Ed25519PublicKey.from_public_bytes(public_key).verify(signature,DOMAIN+raw)
    except InvalidSignature as error:raise ReleaseError("Invalid release signature.") from error
    if not known_good and not parse_timestamp(data["created_at"]).timestamp()<=clock()<parse_timestamp(data["expires_at"]).timestamp():raise ReleaseError("Release outside approved validity.")
    return data


def verify_artifacts(root,data):
    _validate(data)
    for row in data["artifacts"]:
        raw=read_artifact(Path(root),row["name"],MAX_SIZE)
        if len(raw)!=row["size"] or sha256(raw).hexdigest()!=row["sha256"]:raise ReleaseError("Artifact size/hash mismatch.")
    return True


def compatibility_evidence(root,components,checks):
    """Create explicit local test evidence bound to exact component bytes."""
    if type(components) is not dict or set(components)!=set(LANES) or type(checks) is not list or not 1<=len(checks)<=32 or any(type(x) is not str or not 1<=len(x)<=200 for x in checks):
        raise ReleaseError("Exact test evidence required.")
    hashes={lane:sha256(read_artifact(Path(root),spec["name"],MAX_SIZE)).hexdigest() for lane,spec in components.items()}
    return encode_canonical({"schema_version":1,"profile":"test","tested":True,"artifact_hashes":hashes,"checks":checks})


def verify_compatibility(raw,data):
    if type(raw) is not bytes or len(raw)>MAX_MANIFEST or sha256(raw).hexdigest()!=data["compatibility_sha256"]:raise ReleaseError("Compatibility evidence pin mismatch.")
    value=decode_canonical(raw)
    if (type(value) is not dict or set(value)!={"schema_version","profile","tested","artifact_hashes","checks"} or
        type(value["schema_version"]) is not int or value["schema_version"]!=1 or value["profile"]!="test" or value["tested"] is not True or
        value["artifact_hashes"]!={row["id"]:row["sha256"] for row in data["artifacts"]} or type(value["checks"]) is not list or
        not 1<=len(value["checks"])<=32 or any(type(x) is not str or not 1<=len(x)<=200 for x in value["checks"])):
        raise ReleaseError("Compatibility evidence does not match artifact set.")
    return value
