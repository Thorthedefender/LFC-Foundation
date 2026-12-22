"""Verify separate native staging lane, no installation or platform-signature bypass."""
from hashlib import sha256
from io import BytesIO
from pathlib import Path
from zipfile import ZipFile,BadZipFile
from ..release.artifacts import read_artifact,ReleaseError
from .manifest import NATIVE,LANES,MAX_SIZE,verify_release,verify_compatibility


def verify_native_offer(directory,raw,signature,public_key,compatibility,*,lane,identity,platform,channel,host_platform,clock):
    if lane not in NATIVE or identity!=NATIVE[lane][0] or platform!=LANES[lane][2]:raise ReleaseError("Wrong native client lane.")
    data=verify_release(raw,signature,public_key,channel=channel,host_platform=host_platform,clock=clock)
    evidence=verify_compatibility(compatibility,data)
    row=next(r for r in data["artifacts"] if r["id"]==lane)
    artifact=read_artifact(Path(directory),row["name"],MAX_SIZE)
    if len(artifact)!=row["size"] or sha256(artifact).hexdigest()!=row["sha256"]:raise ReleaseError("Native artifact integrity mismatch.")
    if platform=="windows-x64":
        location=int.from_bytes(artifact[60:64],"little")
        if len(artifact)<64 or artifact[:2]!=b"MZ" or artifact[location:location+6]!=b"PE\0\0\x64\x86":raise ReleaseError("Expected native x64 PE.")
    elif platform=="android-api26":
        try:
            with ZipFile(BytesIO(artifact)) as z:
                if len(z.namelist())!=len(set(z.namelist())) or not {"AndroidManifest.xml","classes.dex"}<=set(z.namelist()) or z.getinfo("AndroidManifest.xml").file_size>1024*1024:raise ReleaseError("Invalid Android package structure.")
        except BadZipFile as exc:raise ReleaseError("Invalid Android package.") from exc
    return {"status":"verified-test-staging-only","lane":lane,"identity":row["native"]["identity"],"audience":row["native"]["audience"],
        "version":row["version"],"name":row["name"],"sha256":row["sha256"],"checks":evidence["checks"],
        "install_allowed":False,"requires_os_signature_and_identity_validation":True}
