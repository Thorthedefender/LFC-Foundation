"""Offline inventory of the December 29 Round 4 development checkpoint.

Reports file correspondence only. Never installs, starts, signs, approves,
admits or executes any artifact; no network or actual host operation.
"""
import argparse
import hashlib
import io
import json
from pathlib import Path
from zipfile import ZipFile

CHECKPOINT = (576632, "c3fbf026b21e12df85dbef20982fa1d29777449a594e5994a3fa0414217d4925")
SERVICES = {
    "lfc-foundation-0.1.0-dev.65.pyz": (430826, "b3e72c21090a9852e17a48b9a8ca8f65694b5616e54a7134ebee353ef0babfe1"),
    "lfc-foundation-0.1.0-dev.65-shared.zip": (580371, "af000cbf2aa62a6a3c876aabf6d8627789a939cc8aab72aee8a9061b9972be63"),
    "lfc-staff-system-0.1.0-dev.39.pyz": (449929, "49923d45257ab102d89b7ab21c4ce9057bbee61334e724280e3f026502808a69"),
    "lfc-reg-system-0.1.0-dev.35.pyz": (340548, "db7d1a9f0000a0d2a0e8c037b07ec2dd55ac14f12858c62e107cf40d167be856"),
    "lfc-website-0.1.0-dev.41.pyz": (402958, "5bac2e08ac22b9532a03af8386cc3b5d545a7567763196635aa0b16b90edf383"),
    "lfc-thor-master-control-panel-0.1.0-dev.39.pyz": (278390, "d420495d213353f0583ace690d448a71f28347ab86c35be89e7e49cf21c15b96"),
}
NATIVE = (
    {"lane":"staff-windows", "version":"0.1.0-dev.34", "name":"lfc-windows-0.1.0-dev.34.exe",
     "size":3937280,"sha256":"5717901c55de1b8bdcbedac89ce509bfaafe04852c349c4acb8d163959ade44d",
     "source_state":"reviewed-source-current", "next_step":"restore exact unsigned build for independent review"},
    {"lane":"ordinary-android", "version":"0.1.0-dev.31", "name":"lfc-android-0.1.0-dev.31-unsigned.apk",
     "size":927245,"sha256":"14592c247a82ad7246d7f7135df6d110bd5e33e9a21c740fbeec8758e5ef197c",
     "source_state":"historical-source", "next_step":"review successor build after multilingual search repair"},
    {"lane":"master-windows", "version":"0.1.0-dev.25", "name":"lfc-owner-windows-0.1.0-dev.25.exe",
     "size":3268608,"sha256":"5316fb82e9d5501a9443f0fe33012a93d7673beefa8ee1e46137602e8c049618",
     "source_state":"historical-provider", "next_step":"separate native candidate review for current service"},
    {"lane":"master-android", "version":"0.1.0-dev.23", "name":"lfc-owner-android-0.1.0-dev.23-unsigned.apk",
     "size":199796,"sha256":"c87d57526a7813a83d61445c587db56c5370cb62e9abdddd24620762b99aeba9",
     "source_state":"historical-provider", "next_step":"separate native candidate review for current service"},
)


# Dated distinct successor identities, not a signed manifest or acceptance.
NATIVE_SUCCESSORS = (
    {"lane":"staff-windows", "version":"0.1.0-dev.34", "name":"lfc-windows-0.1.0-dev.34.exe",
     "size":3937280,"sha256":"5717901c55de1b8bdcbedac89ce509bfaafe04852c349c4acb8d163959ade44d",
     "source_state":"reviewed-unsigned-compile","source_commit":"2b1aa009581ec7f259d6899d9e31c9cc1fd87b78",
     "next_step":"independent delivery and device review"},
    {"lane":"ordinary-android", "version":"0.1.0-dev.32", "name":"lfc-android-0.1.0-dev.32-unsigned.apk",
     "size":965629,"sha256":"d0dc855e28c8d040300099aa572ed4c5829cf4bcb8817e469742028e6087274d",
     "source_state":"reviewed-unsigned-compile","source_commit":"27dac87f14b26716193016d41cc8d8e6a58bf3c7",
     "next_step":"independent delivery and device review"},
    {"lane":"master-windows", "version":"0.1.0-dev.26", "name":"lfc-owner-windows-0.1.0-dev.26.exe",
     "size":3268608,"sha256":"5316fb82e9d5501a9443f0fe33012a93d7673beefa8ee1e46137602e8c049618",
     "source_state":"reviewed-unsigned-compile","source_commit":"8966b651e525133bd8d707321d2f470dbbce592a",
     "historical_byte_identity":"0.1.0-dev.25",
     "next_step":"independent metadata, delivery and device review"},
    {"lane":"master-android", "version":"0.1.0-dev.24", "name":"lfc-owner-android-0.1.0-dev.24-unsigned.apk",
     "size":199796,"sha256":"23bac7c97c79e2c4393c15771c5027cb4dccbeaf81b19795ee6b61ca1eb79378",
     "source_state":"reviewed-unsigned-compile","source_commit":"857c85b5b6eb172631fe37a74204ee4e584d0d77",
     "next_step":"independent delivery and device review"},
)
NATIVE_COHORTS = {"historical": NATIVE, "20261230-native": NATIVE_SUCCESSORS}


def digest(data):
    return hashlib.sha256(data).hexdigest()

def exact_file(path, size, pin):
    if not path.is_file() or path.is_symlink() or path.resolve() != path.absolute():
        return None
    if path.stat().st_size != size:
        return None
    data = path.read_bytes()
    return data if len(data) == size and digest(data) == pin else None

def inventory(checkpoint, native_dir=None, native_cohort="historical"):
    if native_cohort not in NATIVE_COHORTS:
        raise ValueError("Unknown native cohort")
    raw = exact_file(checkpoint, *CHECKPOINT)
    if raw is None:
        raise ValueError("Exact unsigned checkpoint not verified")
    service_rows = []
    with ZipFile(io.BytesIO(raw)) as package:
        names = package.namelist()
        expected = set(SERVICES) | {"SHA256SUMS.txt", "READ-ME-NOT-FOR-INSTALL.txt"}
        if len(names) != len(expected) or set(names) != expected or package.testzip() is not None:
            raise ValueError("Checkpoint inventory not verified")
        for name, (size, pin) in SERVICES.items():
            content = package.read(name)
            if len(content) != size or digest(content) != pin:
                raise ValueError("Service bytes not verified")
            service_rows.append({"name":name,"size":size,"sha256":pin,"status":"unsigned-bytes-verified"})
    if native_dir is not None and (not native_dir.is_dir() or native_dir.is_symlink()
                                   or native_dir.resolve() != native_dir.absolute()):
        raise ValueError("Native directory unavailable")
    native_rows = []
    for record in NATIVE_COHORTS[native_cohort]:
        row = dict(record)
        name = row.get("name")
        if native_dir is None:
            row["file_observation"] = "not-checked"
        else:
            path = native_dir / name
            if not path.exists() and not path.is_symlink():
                row["file_observation"] = "missing"
            elif exact_file(path, row["size"], row["sha256"]) is None:
                row["file_observation"] = "not-exact"
            else:
                row["file_observation"] = "exact-unsigned-bytes"
        row["current_cohort_accepted"] = False
        native_rows.append(row)
    return {"status":"inventory-only","source_review_snapshot": ("2026-12-30T06:45:00Z" if native_cohort == "historical" else "2026-12-30T16:50:00Z"),
            "native_cohort": native_cohort,
            "source_heads_checked_live":False,"service_archives_verified":len(service_rows),
            "services":service_rows,"native_lanes":native_rows,
            "native_lanes_accepted":0,"signed_release_verified":False,
            "ci_review_verified":False,"tower_readiness_verified":False,
            "installation_authorized":False}

def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("checkpoint", type=Path)
    parser.add_argument("--native-directory", type=Path)
    parser.add_argument("--native-cohort", choices=tuple(NATIVE_COHORTS), default="historical")
    args = parser.parse_args(argv)
    try:
        report = inventory(args.checkpoint, args.native_directory, args.native_cohort)
    except (OSError, ValueError):
        parser.exit(2, "Exact development inventory unavailable. No readiness claimed.\n")
    print(json.dumps(report, indent=2, ensure_ascii=False, sort_keys=True))

if __name__ == "__main__":
    main()
