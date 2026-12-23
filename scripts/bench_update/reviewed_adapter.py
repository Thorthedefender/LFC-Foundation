"""Signed TEST connected-adapter declaration for compatible future cohorts.

A reserved machine-readable record in the existing signed compatibility
checks binds a fixed host-owned adapter protocol to the manifest's exact
artifact hashes. It does not authorize CI, activation, or a migration.
Keeping schema 1 permits existing native receipt/manifest readers.
"""
from hashlib import sha256
from pathlib import Path

from lfc_foundation.ecosystem.compatibility import verify_service_runtime_pins
from lfc_foundation.ecosystem.manifest import (
    HOSTS,MAX_MANIFEST,SHA,ReleaseError,verify_release,verify_compatibility,verify_artifacts,
)
from lfc_foundation.release.artifacts import read_artifact
from native_bench import pairing_cohort

PREFIX="LFC-CONNECTED-ADAPTER/"
NAME="round3-pairing-v1"
MARKER=PREFIX+"1:"+NAME
SELECTOR="round3-reviewed-pairing"
LANES={"staff":"staff-service","reg":"registration-service","website":"website-service","owner-service":"owner-service"}
# Exact previously reviewed generation is the lower compatibility floor.
# Same-version substitutions are not permitted through this declaration.
FLOORS={
    "foundation-core":(65,pairing_cohort.FOUNDATION["lfc-foundation-0.1.0-dev.65.pyz"]),
    "foundation-shared":(65,pairing_cohort.FOUNDATION["lfc-foundation-0.1.0-dev.65-shared.zip"]),
    "staff-service":(33,pairing_cohort.PROVIDERS["staff"]),
    "registration-service":(28,pairing_cohort.PROVIDERS["reg"]),
    "website-service":(30,pairing_cohort.PROVIDERS["website"]),
    "owner-service":(27,pairing_cohort.LEVEL0_OWNER),
}


def declaration(evidence):
    entries=[x for x in evidence["checks"] if x.startswith(PREFIX)]
    if not entries:return None
    if entries!=[MARKER]:raise ReleaseError("Unsupported or repeated connected adapter declaration")
    return NAME


def recipe_checks(checks,adapter=None):
    if type(checks) is not list or not checks or any(type(x) is not str or x.startswith(PREFIX) for x in checks):
        raise ReleaseError("Reserved connected adapter record requires explicit recipe field")
    if adapter is None:return checks
    if adapter!=NAME:raise ReleaseError("Unsupported connected adapter")
    return [*checks,MARKER]


def projection(release,data,evidence):
    """Inspect exact signed-lane metadata and embedded owning pins; no imports."""
    if data["channel"]!="bench-fixture-test" or declaration(evidence)!=NAME:
        raise ReleaseError("Explicit approved TEST adapter declaration required")
    rows={row["id"]:row for row in data["artifacts"]}
    for lane,(floor,digest) in FLOORS.items():
        row=rows[lane]
        version=int(row["version"].rsplit(".",1)[1])
        if version<floor or (version==floor and row["sha256"]!=digest):
            raise ReleaseError("Below compatible adapter floor or substituted exact baseline")
        # A known baseline hash cannot masquerade as a new version.
        if version>floor and row["sha256"]==digest:
            raise ReleaseError("Artifact version equivocation")
        if lane.endswith("-service") and not any(dep["id"]=="foundation-core" for dep in row["dependencies"]):
            raise ReleaseError("Common Foundation runtime required")
    for lane,suffix in (("foundation-core",".pyz"),("foundation-shared","-shared.zip")):
        row=rows[lane]
        if row["name"]!="lfc-foundation-"+row["version"]+suffix:raise ReleaseError("Exact Foundation pair naming required")
    verify_service_runtime_pins(Path(release),data)
    return {
        "foundation":{rows[lane]["name"]:rows[lane]["sha256"] for lane in ("foundation-core","foundation-shared")},
        "providers":{name:{key:rows[lane][key] for key in ("name","sha256","version")} for name,lane in LANES.items()},
    }


def verified_projection(release,expected,public_key,host):
    """Independently authenticate the exact manifest before child staging."""
    if type(expected) is not str or not SHA.fullmatch(expected) or type(public_key) is not bytes or len(public_key)!=32 or host not in HOSTS:
        raise ReleaseError("Independent TEST manifest trust required")
    release=Path(release).absolute()
    raw=read_artifact(release,"manifest.json",MAX_MANIFEST)
    if sha256(raw).hexdigest()!=expected:raise ReleaseError("Exact connected manifest changed")
    data=verify_release(raw,read_artifact(release,"manifest.ed25519",64),public_key,
        channel="bench-fixture-test",host_platform=host,known_good=True)
    evidence=verify_compatibility(read_artifact(release,"compatibility.json",MAX_MANIFEST),data)
    verify_artifacts(release,data)
    return projection(release,data,evidence)


def child_trust_args(args,key,host):
    if args[args.index("--cohort")+1]!=SELECTOR:return tuple(args)
    if type(key) is not bytes or len(key)!=32 or host not in HOSTS:
        raise ReleaseError("Independent TEST child trust required")
    return (*args,"--reviewed-key-hex",key.hex(),"--reviewed-host-platform",host)

def verify_successor(previous,candidate):
    """A reviewed automatic successor cannot downgrade/relabel owning artifacts.

    This compares committed current to pending candidate only. The journal's
    exact previous-release recovery is not subject to the forward rule.
    """
    old={row["id"]:row for row in previous["artifacts"]}
    new={row["id"]:row for row in candidate["artifacts"]}
    for lane in FLOORS:
        before,after=old[lane],new[lane]
        a=int(before["version"].rsplit(".",1)[1]);b=int(after["version"].rsplit(".",1)[1])
        same=before["sha256"]==after["sha256"]
        if b<a or (b==a)!=same:raise ReleaseError("Reviewed successor version/artifact equivocation")
