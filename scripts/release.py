"""Create or verify TEST candidates only; no upload, release or deployment."""
from __future__ import annotations

import argparse
from hashlib import sha256
from pathlib import Path
import subprocess
import sys

from build import ROOT, VERSION
from build_shared import build_shared, build_python, git_bytes
from lfc_foundation.release import build_manifest, sign_manifest, verify_manifest, ReleaseError
from lfc_foundation.release.artifacts import read_artifact
from lfc_foundation.security import FileSecrets, SecretRef, SecurityError
from lfc_foundation.values import encode_canonical


def candidate(output: Path, key_root: Path, key_name: str) -> None:
    revision = git_bytes(ROOT, "rev-parse", "HEAD").decode("ascii").strip()
    if git_bytes(ROOT, "status", "--porcelain", "--untracked-files=all"):
        raise ReleaseError("Candidate requires clean tracked source and no untracked files.")
    # Ignore rules must not allow untracked Python source to enter the zipapp.
    tracked = set(git_bytes(ROOT, "ls-files", "-z", "src/").decode("utf-8").strip("\0").split("\0"))
    actual = {p.relative_to(ROOT).as_posix() for p in (ROOT / "src/lfc_foundation").rglob("*.py")}
    if actual != {name for name in tracked if name.endswith(".py")}:
        raise ReleaseError("Python source differs from tracked file set.")
    secret = FileSecrets(key_root, [key_name]).resolve(SecretRef("file", key_name))
    output.mkdir(mode=0o700, parents=False, exist_ok=False)
    if git_bytes(ROOT, "show", revision + ":src/lfc_foundation/version.py") != (ROOT / "src/lfc_foundation/version.py").read_bytes():
        raise ReleaseError("Candidate version source differs from Git blob.")
    package = build_python(ROOT, revision, output / f"lfc-foundation-{VERSION}.pyz")
    build_shared(ROOT, revision, output / f"lfc-foundation-{VERSION}-shared.zip")
    if git_bytes(ROOT, "rev-parse", "HEAD").decode("ascii").strip() != revision or git_bytes(
            ROOT, "status", "--porcelain", "--untracked-files=all"):
        raise ReleaseError("Source changed during candidate build.")
    manifest = build_manifest(output, version=VERSION, source_commit=revision,
        dependencies_sha256=sha256(git_bytes(ROOT, "show", revision + ":requirements-offline-linux-x64.lock")).hexdigest(),
        compatibility_sha256=sha256(git_bytes(ROOT, "show", revision + ":registry/dependencies.json")).hexdigest(),
        profile="test")
    signature = sign_manifest(manifest, secret, profile="test")
    (output / "manifest.json").write_bytes(manifest)
    (output / "manifest.ed25519").write_bytes(signature)
    print(f"Local TEST candidate: {VERSION} {revision}; {package.name}; no publication.")


def verify(output: Path, public_key_file: Path, version: str, commit: str) -> None:
    trusted = read_artifact(public_key_file.parent, public_key_file.name, 32)
    result = verify_manifest(output, read_artifact(output, "manifest.json", 256 * 1024),
                             read_artifact(output, "manifest.ed25519", 64), trusted,
                             expected_version=version, expected_commit=commit)
    print(encode_canonical(result).decode("utf-8"))


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    create = commands.add_parser("candidate")
    create.add_argument("--output-dir", required=True, type=Path)
    create.add_argument("--test-key-root", required=True, type=Path)
    create.add_argument("--test-key-name", required=True)
    check = commands.add_parser("verify")
    check.add_argument("--output-dir", required=True, type=Path)
    check.add_argument("--trusted-public-key", required=True, type=Path)
    check.add_argument("--expected-version", required=True)
    check.add_argument("--expected-commit", required=True)
    args = parser.parse_args()
    try:
        if args.command == "candidate":
            candidate(args.output_dir.absolute(), args.test_key_root.absolute(), args.test_key_name)
        else:
            verify(args.output_dir.absolute(), args.trusted_public_key.absolute(),
                   args.expected_version, args.expected_commit)
        return 0
    except (ValueError, OSError, subprocess.CalledProcessError, SecurityError):
        print("Candidate operation failed; no verified release produced.", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
