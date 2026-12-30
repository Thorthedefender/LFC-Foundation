"""Detached twelve-lane TEST input review. No manifest, signing, CI or activation."""
import argparse
import hashlib
import json
from pathlib import Path
import sys
from zipfile import ZipFile

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
from lfc_foundation.ecosystem.manifest import LANES, HOSTS, dependencies
from lfc_foundation.ecosystem.compatibility import verify_service_runtime_pins
from round4_candidate_inventory import SERVICES, NATIVE_SUCCESSORS, exact_file

TARGET = "linux-x86_64-cpython312"
SERVICE_SPEC = (
    ("foundation-core","lfc-foundation-0.1.0-dev.65.pyz","0.1.0-dev.65","d57bba659e6f349414e3659c346775a4575e848f"),
    ("foundation-shared","lfc-foundation-0.1.0-dev.65-shared.zip","0.1.0-dev.65","d57bba659e6f349414e3659c346775a4575e848f"),
    ("staff-service","lfc-staff-system-0.1.0-dev.39.pyz","0.1.0-dev.39","4d14227868c411d67a4b919dd96a0bb06c2449a3"),
    ("registration-service","lfc-reg-system-0.1.0-dev.35.pyz","0.1.0-dev.35","2bf62f13818733ca67d9f4f4d139f1aa5f17ada0"),
    ("website-service","lfc-website-0.1.0-dev.41.pyz","0.1.0-dev.41","e1a42755aaaaf92f1229a4e660c1d2f0f3687002"),
    ("owner-service","lfc-thor-master-control-panel-0.1.0-dev.39.pyz","0.1.0-dev.39","ff33c1ded428c457f8efba4d93cd393eae95e487"),
)
LEGACY = (
    ("foundation-legacy-core","lfc-foundation-0.1.0-dev.18.pyz",260411,"3d7fed1818023b65822916550f2f2d982a778fd0f3fe56d5b3a673f453676999"),
    ("foundation-legacy-shared","lfc-foundation-0.1.0-dev.18-shared.zip",96321,"8a494a29863d56667c82d8b5f9e93d4c8cfb8758b339cb8e64c7cf1c14a4ffe3"),
)
SOURCE_PIN = {
    "ordinary-android-foundation.json":"830187aadfd74479f7aabc8eba7628dc7db9d346",
    "staff-windows-foundation.json":"659ee6dc6c9256a81c2efdd4e7ded3a2fc3ee7aa",
    "master-windows-provider.json":"c07acec1b13f19b95e1f0063a4e4199a5b6ab626",
    "master-android-provider.json":"215807d5900ed532d7abbd84af3ee0a75ee469b3",
    "master-foundation.json":"94687c14a8fbab011ed4ab63e38b970fbc71fd92",
}
def require(condition):
    if not condition:
        raise ValueError("Detached TEST input correspondence denied")

def sha(raw):
    return hashlib.sha256(raw).hexdigest()

def source_pin(root, name):
    p = root / name
    require(p.is_file() and not p.is_symlink() and p.resolve() == p.absolute())
    raw = p.read_bytes()
    require(hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest() == SOURCE_PIN[name])
    return json.loads(raw)

def review(artifacts, pins):
    artifacts, pins = artifacts.absolute(), pins.absolute()
    require(artifacts.resolve() == artifacts and artifacts.is_dir() and pins.resolve() == pins and pins.is_dir())
    require(set(p.name for p in pins.iterdir()) == set(SOURCE_PIN))
    rows = {}
    def add(lane, name, version, source, size, digest):
        require(lane not in rows and exact_file(artifacts/name, size, digest) is not None)
        rows[lane] = dict(id=lane, name=name, version=version, source_commit=source,
                          repository=LANES[lane][0], size=size, sha256=digest)
    for lane,name,version,source in SERVICE_SPEC:
        add(lane,name,version,source,*SERVICES[name])
    for lane,name,size,digest in LEGACY:
        add(lane,name,"0.1.0-dev.18","b74d6af2f4ac6a5ff63da4d4f31559f3cb74e9c8",size,digest)
    for lane,n in zip(("staff-windows","attendee-staff-android","owner-windows","owner-android"),NATIVE_SUCCESSORS):
        add(lane,n["name"],n["version"],n["source_commit"],n["size"],n["sha256"])
    require(set(rows) == set(LANES) and set(p.name for p in artifacts.iterdir()) == {r["name"] for r in rows.values()})
    require(TARGET in HOSTS)
    for lane,r in rows.items():
        r["dependencies"] = [{"id":d,"sha256":rows[d]["sha256"]} for d in dependencies(lane,rows)]
    # Existing structural ZIP pin verifier only; not an authenticated manifest
    # and not the connected-adapter admission or signed release check.
    require(verify_service_runtime_pins(artifacts, {"artifacts":list(rows.values())}) is True)
    def foundation(pin, lanes):
        first, second = (rows[lane] for lane in lanes)
        require(pin["version"] == first["version"] and pin["source_commit"] == first["source_commit"]
                and pin["artifacts"] == [{k:r[k] for k in ("name","size","sha256")} for r in (first,second)])
    for name in ("ordinary-android-foundation.json","staff-windows-foundation.json"):
        foundation(source_pin(pins,name), ("foundation-legacy-core","foundation-legacy-shared"))
    foundation(source_pin(pins,"master-foundation.json"), ("foundation-core","foundation-shared"))
    owner = rows["owner-service"]
    with ZipFile(artifacts/owner["name"]) as z:
        require(len(set(z.namelist())) == len(z.namelist()) and z.testzip() is None)
        digests = {sha(z.read(n)) for n in z.namelist() if n.startswith("lfc_owner/identity/") and n.endswith(".json")}
        for name,lane in (("master-windows-provider.json","owner-windows"),("master-android-provider.json","owner-android")):
            pin=source_pin(pins,name)
            require((pin["provider_version"],pin["provider_commit"],pin["provider_sha256"],pin["client_version"]) ==
                    (owner["version"],owner["source_commit"],owner["sha256"],rows[lane]["version"]))
            contract_hashes=[v for k,v in pin.items() if k.endswith("_sha256") and k!="provider_sha256"]
            require(len(contract_hashes)==10 and set(contract_hashes)<=digests)
    return {"status":"unsigned-input-review-only","proposed_host_platform":TARGET,
            "actual_host_runtime_verified":False,"artifact_count":12,
            "service_runtime_pins_verified":4,"native_source_pins_verified":5,
            "artifact_rows":[rows[lane] for lane in LANES],
            "manifest_created":False,"signing_authorized":False,"ci_authorized":False,
            "connected_adapter_admitted":False,"installation_authorized":False}

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("artifacts",type=Path)
    p.add_argument("pins",type=Path)
    args=p.parse_args()
    try:
        result=review(args.artifacts,args.pins)
    except (OSError,ValueError,KeyError,TypeError):
        p.exit(2,"Detached unsigned input review denied. No release prepared.\n")
    print(json.dumps(result,sort_keys=True,indent=2))

if __name__=="__main__":
    main()
