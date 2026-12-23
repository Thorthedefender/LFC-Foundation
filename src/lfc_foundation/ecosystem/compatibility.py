"""Independently inspect actual service package Foundation pins before activation."""
from hashlib import sha256
from io import BytesIO
from pathlib import Path
from zipfile import ZipFile,BadZipFile
import json

from ..release.artifacts import read_artifact,ReleaseError
from .manifest import MAX_SIZE

SERVICE_MODULES={
    "staff-service":"staff_system",
    "registration-service":"reg_system",
    "website-service":"website",
    "owner-service":"lfc_owner",
}

def _unique(pairs):
    data={}
    for key,value in pairs:
        if key in data:raise ReleaseError("Duplicate service runtime pin field.")
        data[key]=value
    return data

def verify_service_runtime_pins(root,data):
    """Validate exact packaged upstream runtime bytes, not a claimed graph alone.

    Service code is never imported or executed here. The caller has already
    authenticated and validated the release manifest. This is a structural
    preflight for independently built, actual deployable service packages.
    """
    rows={row["id"]:row for row in data["artifacts"]}
    for lane,module in SERVICE_MODULES.items():
        service=rows[lane]
        selected=[dep["id"] for dep in service["dependencies"] if dep["id"] in ("foundation-core","foundation-legacy-core")]
        if len(selected)!=1:raise ReleaseError("Ambiguous signed service runtime.")
        core=rows[selected[0]]
        shared=rows["foundation-shared" if selected[0]=="foundation-core" else "foundation-legacy-shared"]
        raw=read_artifact(Path(root),service["name"],MAX_SIZE)
        if len(raw)!=service["size"] or sha256(raw).hexdigest()!=service["sha256"]:raise ReleaseError("Service artifact mismatch.")
        try:
            with ZipFile(BytesIO(raw)) as archive:
                name=module+"/foundation-pin.json"
                candidates=[info for info in archive.infolist() if info.filename==name]
                if len(candidates)!=1 or not 0<candidates[0].file_size<=65536:raise ReleaseError("Unique bounded service Foundation pin required.")
                pin=json.loads(archive.read(candidates[0]),object_pairs_hook=_unique)
            expected=[{k:row[k] for k in ("name","size","sha256")} for row in (core,shared)]
            if (type(pin) is not dict or type(pin["schema_version"]) is not int or pin["schema_version"]!=1 or
                pin["status"]!="development-only" or pin["provider"]!="LFC-Foundation" or pin["consumer"]!=service["repository"]
                or pin["version"]!=core["version"] or pin["source_commit"]!=core["source_commit"] or pin["artifacts"]!=expected):
                raise ReleaseError("Service embedded Foundation pin does not match signed dependency lane.")
        except (BadZipFile,KeyError,TypeError,ValueError,UnicodeError) as exc:
            raise ReleaseError("Invalid service runtime pin.") from exc
    return True
