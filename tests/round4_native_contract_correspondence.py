"""Read-only correspondence witness for exact Round 4 ordinary client source.
This does not run a client, install packages, certify runtime compatibility or
authorize expansion of a consumer contract. Inputs are detached reviewed files.
"""
import argparse
import hashlib
import io
import json
from pathlib import Path
import zipfile

CHECKPOINT = "c3fbf026b21e12df85dbef20982fa1d29777449a594e5994a3fa0414217d4925"
PACKAGES = {
    "staff": ("lfc-staff-system-0.1.0-dev.39.pyz", "49923d45257ab102d89b7ab21c4ce9057bbee61334e724280e3f026502808a69"),
    "reg": ("lfc-reg-system-0.1.0-dev.35.pyz", "db7d1a9f0000a0d2a0e8c037b07ec2dd55ac14f12858c62e107cf40d167be856"),
    "web": ("lfc-website-0.1.0-dev.41.pyz", "5bac2e08ac22b9532a03af8386cc3b5d545a7567763196635aa0b16b90edf383"),
}
COPIES = (
    ("LFC-Android/config/reg-android-desk-v1.json", "bd6e26ac4de71dc157aa84ba51a2ec69a452fbcb", "reg", "reg_system/desk/android-desk-v1.json", "exact"),
    ("LFC-Android/config/reg-android-offline-v1.json", "9595cb5659dc4aed4250d9c28a133140ca5c343e", "reg", "reg_system/offline/android-offline-v1.json", "exact"),
    ("LFC-Android/config/reg-android-registration-v1.json", "21a9affc4ff684095cc6e9195d9847fcaf45d063", "reg", "reg_system/webapi/android-registration-v1.json", "exact"),
    ("LFC-Android/config/staff-android-console-v1.json", "fd441f6c9bb30a2fcc8cc6c5fec5714cd7c4f227", "staff", "staff_system/console/android-console-v1.json", "exact"),
    ("LFC-Android/config/staff-android-gateway-v1.json", "b66599268b0bf5b36d818d79de746c9517a0a9e4", "staff", "staff_system/offline/android-gateway-v1.json", "exact"),
    ("LFC-Android/config/staff-public-program-v1.json", "2dc9663b4359d3b5a58be094aeeca5f81145b006", "staff", "staff_system/program/public-program-v1.json", "exact"),
    ("LFC-Android/config/website-public-content-v1.json", "406a5a141213701c1d2c8b218f0e336ca840bd80", "web", "website/integration/public-content-v1.json", "exact"),
    ("LFC-Windows/config/staff-role-console-v1.json", "28c103bfc68daf3f0069f6ea0146efa5d6286348", "staff", "staff_system/console/console-v1.json", "exact"),
    ("LFC-Windows/config/staff-offline-v1.json", "e99c06fd626dd4a86d90c2d485d6ab2b76d37411", "staff", "staff_system/offline/gateway-v1.json", "exact"),
    ("LFC-Windows/config/staff-console-v1.json", "5ce58175cc41895287fb9185342c9c581dcd00f7", "staff", "staff_system/console/console-v1.json", "subset"),
    ("LFC-Windows/config/staff-department-console-v1.json", "5f3d13928cbe0878554fed97d6d5ad4e47e29ebb", "staff", "staff_system/console/console-v1.json", "subset"),
    ("LFC-Windows/config/staff-hr-console-v1.json", "ccc13e1e32488130db42384f72d7281d6b76c9d3", "staff", "staff_system/console/console-v1.json", "subset"),
)

def require(condition, label):
    if not condition:
        raise ValueError(label)

def blob_digest(raw):
    return hashlib.sha1(b"blob " + str(len(raw)).encode("ascii") + b"\0" + raw).hexdigest()

def checked_zip(data):
    result = zipfile.ZipFile(io.BytesIO(data))
    require(len(result.namelist()) == len(set(result.namelist())), "ambiguous ZIP members")
    require(result.testzip() is None, "ZIP CRC mismatch")
    return result

def compare(copy, owner, kind):
    if kind == "exact":
        return copy == owner
    small, full = json.loads(copy), json.loads(owner)
    # The old, deliberately narrower consumer can have its historical version
    # label. No consumer command is added, modified, or removed by this check.
    if set(small) != set(full):
        return False
    if any(small[k] != full[k] for k in small if k not in ("version", "commands")):
        return False
    commands, provider = small["commands"], full["commands"]
    return bool(commands) and all(k in provider and provider[k] == value for k, value in commands.items())

def run(checkpoint, source):
    raw = checkpoint.read_bytes()
    require(hashlib.sha256(raw).hexdigest() == CHECKPOINT, "wrong checkpoint")
    packages = {}
    with checked_zip(raw) as outer:
        for kind, (name, digest) in PACKAGES.items():
            package = outer.read(name)
            require(hashlib.sha256(package).hexdigest() == digest, "wrong provider package")
            packages[kind] = checked_zip(package)
    try:
        for name, sha, provider, member, kind in COPIES:
            path = source / name
            require(path.is_file() and not path.is_symlink(), "missing ordinary client copy")
            copy = path.read_bytes()
            require(blob_digest(copy) == sha, "wrong ordinary client source bytes")
            require(compare(copy, packages[provider].read(member), kind), "contract correspondence denied")
    finally:
        for package in packages.values():
            package.close()
    return len(COPIES)

if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("checkpoint", type=Path)
    parser.add_argument("native_source", type=Path)
    args = parser.parse_args()
    try:
        count = run(args.checkpoint, args.native_source)
    except (ValueError, OSError, KeyError, TypeError, zipfile.BadZipFile):
        parser.exit(2, "Exact detached ordinary client correspondence not verified.\n")
    print(f"{count} ordinary client contract copies verified; runtime compatibility not asserted.")
