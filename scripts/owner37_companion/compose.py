#!/usr/bin/env python3
"""Compose a new, separately reviewed Round 3 TEST preparation; no execution or setup."""
from argparse import ArgumentParser
from hashlib import sha256
from pathlib import Path, PurePosixPath
from zipfile import ZipFile
import json
import os
import re
import stat

BASE_SHA = "8e335fc46276e6a28fdca4c9f2f3662804b9aac149e3856303033cb55f63450d"
DEVELOPMENT_SHA = "b5ae32cdea7901f9c1f095832e27328346737c959dc8d5424dc50f493b1e291b"
BASE_ROOT = "LFC-Round3-TEST-Recovery-Preparation/"
HOST_COMMIT = "bdc439071eb6b3a3fe467cdab0efd32cbd2bd78f"
HOST_TREE = "e54651a6a665f92223a6bab3d3e7727380b52b67"
CHANGED = (
    "artifacts/lfc-thor-master-control-panel-0.1.0-dev.37.pyz",
    "artifacts/lfc-owner-windows-0.1.0-dev.23.exe",
    "artifacts/lfc-owner-android-0.1.0-dev.21-unsigned.apk",
)
MAX_ARCHIVE = 64 * 1024 * 1024
MAX_FILE = 8 * 1024 * 1024
HEX = re.compile(r"[0-9a-f]{64}")
PART = re.compile(r"[A-Za-z0-9_.-]+")


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


def digest(raw):
    return sha256(raw).hexdigest()


def safe_name(name):
    require(type(name) is str and 0 < len(name) <= 256, "invalid file name")
    parts = name.split("/")
    require(all(PART.fullmatch(part) and part not in (".", "..") for part in parts)
            and not any(part in (".git", "private-env", "private-test") for part in parts),
            "unsafe or private preparation path")
    return name


def archive(path, expected, prefix=""):
    """Authenticate whole archive before interpreting any member; never extract arbitrarily."""
    path = Path(path)
    require(path.is_file() and not path.is_symlink() and path.stat().st_size <= MAX_ARCHIVE,
            "expected bounded local archive")
    raw = path.read_bytes()
    require(len(raw) <= MAX_ARCHIVE and digest(raw) == expected, "archive SHA-256 mismatch")
    from io import BytesIO
    results = {}
    with ZipFile(BytesIO(raw)) as source:
        entries = source.infolist()
        require(len(entries) <= 1500 and sum(e.file_size for e in entries) <= MAX_ARCHIVE,
                "archive limits denied")
        for entry in entries:
            require(entry.filename.startswith(prefix) and not entry.is_dir(), "unexpected archive layout")
            name = safe_name(entry.filename[len(prefix):])
            mode = entry.external_attr >> 16
            require(stat.S_IFMT(mode) in (0, stat.S_IFREG) and not mode & 0o7000
                    and entry.file_size <= MAX_FILE and name not in results,
                    "invalid, duplicate, or special file")
            data = source.read(entry)
            require(len(data) == entry.file_size, "invalid archive member length")
            results[name] = (data, 0o755 if mode & 0o111 else 0o644)
    return results


def checksums(files):
    return "".join(f"{digest(data)}  ./{name}\n" for name, (data, _) in sorted(files.items())
                   if name != "SHA256SUMS.txt").encode("ascii")


def verify_base(files):
    require("SHA256SUMS.txt" in files, "base checksum file missing")
    # Original writer uses sorted name order, with ./ prefix. Compare parsed
    # coverage rather than whitespace/order: every original file is checked.
    listed = {}
    for row in files["SHA256SUMS.txt"][0].decode("ascii").splitlines():
        sha, sep, name = row.partition("  ./")
        require(sep and HEX.fullmatch(sha) and safe_name(name) not in listed,
                "base checksum record invalid")
        listed[name] = sha
    require(set(listed) == set(files) - {"SHA256SUMS.txt"}
            and all(digest(files[n][0]) == h for n, h in listed.items()),
            "base checksum coverage or hash mismatch")


def index(files):
    return {name: {"sha256": digest(data), "mode": mode} for name, (data, mode) in sorted(files.items())}


def json_unique(raw):
    def pairs(items):
        result = {}
        for key, value in items:
            require(key not in result, "duplicate JSON key")
            result[key] = value
        return result
    return json.loads(raw, object_pairs_hook=pairs)


def load_payload(root, manifest):
    require(type(manifest) is dict and set(manifest) == {"schema_version","base_sha256","development_sha256","host_commit","host_tree","overlay","final"}
            and type(manifest["schema_version"]) is int and manifest["schema_version"] == 1
            and manifest["base_sha256"] == BASE_SHA and manifest["development_sha256"] == DEVELOPMENT_SHA
            and manifest["host_commit"] == HOST_COMMIT and manifest["host_tree"] == HOST_TREE
            and type(manifest["overlay"]) is dict and type(manifest["final"]) is dict,
            "companion manifest mismatch")
    result = {}
    for name, entry in manifest["overlay"].items():
        safe_name(name)
        require(type(entry) is dict and set(entry) == {"sha256","mode"}
                and type(entry["sha256"]) is str and HEX.fullmatch(entry["sha256"])
                and type(entry["mode"]) is int and entry["mode"] in (0o644,0o755),
                "invalid overlay metadata")
        path = root.joinpath(*PurePosixPath(name).parts)
        require(path.is_file() and path.resolve() == path.absolute()
                and path.stat().st_size <= MAX_FILE, "invalid companion payload file")
        data = path.read_bytes()
        require(digest(data) == entry["sha256"], "companion payload SHA-256 mismatch")
        result[name] = (data, entry["mode"])
    return result


def compose_data(base, development, overlay):
    verify_base(base)
    require(all(name in development and name not in base and name not in overlay for name in CHANGED),
            "changed artifact lanes missing or unexpectedly overlapping")
    result = dict(base)
    result.update(overlay)
    result.update({name: development[name] for name in CHANGED})
    result["SHA256SUMS.txt"] = (checksums(result), 0o644)
    return result


def write_new_tree(target, files):
    """Only a new canonical target; fail closed before writing if it exists."""
    require(os.name=="posix" and os.geteuid()!=0, "use a regular non-root Linux/Pi user")
    target = Path(target).absolute()
    require(target.parent.is_dir() and target.parent.resolve(strict=True) == target.parent
            and target.name not in ("", ".", "..", ".git","private-env","private-test") and not os.path.lexists(target),
            "new target under a canonical existing parent required")
    for parent in target.parents:
        require(parent.name not in (".git","private-env","private-test")
                and not ((parent/"HOST-SOURCE.txt").exists() and (parent/"bench.sh").exists()),
                "choose a sibling new folder, not a directory inside an earlier preparation or bench")
    # Exclusive creation; never replace an existing directory even on a race.
    target.mkdir(mode=0o700)
    for name, (data, mode) in sorted(files.items()):
        safe_name(name)
        path = target.joinpath(*PurePosixPath(name).parts)
        path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        with path.open("xb") as output:
            output.write(data)
        path.chmod(mode)
    actual = {}
    for name in files:
        path=target.joinpath(*PurePosixPath(name).parts)
        require(path.is_file() and not path.is_symlink(), "written file type differs")
        actual[name]=(path.read_bytes(),stat.S_IMODE(path.stat().st_mode))
    require(index(actual)==index(files), "written data or mode differs")


def main():
    p = ArgumentParser(description=__doc__)
    p.add_argument("base", type=Path, help="original immutable recovery preparation ZIP")
    p.add_argument("development", type=Path, help="exact Owner37 development checkpoint ZIP")
    p.add_argument("target", type=Path, help="new directory; never existing")
    args = p.parse_args()
    try:
        root = Path(__file__).resolve().parent
        manifest_path=root/"manifest.json"
        require(manifest_path.is_file() and not manifest_path.is_symlink()
                and manifest_path.stat().st_size<=262144,"invalid companion manifest file")
        manifest = json_unique(manifest_path.read_bytes())
        overlay = load_payload(root/"overlay", manifest)
        result = compose_data(archive(args.base,BASE_SHA,BASE_ROOT), archive(args.development,DEVELOPMENT_SHA),overlay)
        require(index(result) == manifest["final"], "final composition differs from reviewed manifest")
        write_new_tree(args.target, result)
    except (OSError,ValueError,KeyError,TypeError) as exc:
        p.exit(2, f"Preparation denied: {exc}. Do not overwrite any existing directory.\n")
    print("New TEST preparation composed and byte-verified; no setup or activation performed.")
    print("Read OWNER37-SUPPLEMENT.md before START-HERE.md.")

if __name__ == "__main__":
    main()
