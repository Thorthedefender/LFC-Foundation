"""End-to-end candidate tooling exercise from a clean checkout; ephemeral keys only."""
from pathlib import Path
import subprocess
import sys
import tempfile
from hashlib import sha256
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from build import ROOT, VERSION
from build_shared import git_bytes


def main() -> None:
    revision = git_bytes(ROOT, "rev-parse", "HEAD").decode("ascii").strip()
    with tempfile.TemporaryDirectory(prefix="lfc-release-check-") as temp:
        work = Path(temp)
        key_dir = work / "keys"
        key_dir.mkdir(mode=0o700)
        key = Ed25519PrivateKey.generate()
        key_file = key_dir / "test.key"
        # Private parent controls access from initial creation.
        key_file.write_bytes(key.private_bytes_raw())
        key_file.chmod(0o600)
        public = key_dir / "test.pub"
        public.write_bytes(key.public_key().public_bytes_raw())
        command = [sys.executable, str(ROOT / "scripts/release.py")]
        candidates = [work / "first", work / "second"]
        for directory in candidates:
            subprocess.run(command + ["candidate", "--output-dir", str(directory),
                "--test-key-root", str(key_dir), "--test-key-name", key_file.name], check=True, cwd=work)
            subprocess.run(command + ["verify", "--output-dir", str(directory),
                "--trusted-public-key", str(public), "--expected-version", VERSION,
                "--expected-commit", revision], check=True, cwd=work)
        left, right = candidates
        names = {p.name for p in left.iterdir()}
        if names != {p.name for p in right.iterdir()}:
            raise RuntimeError("Candidate file set mismatch.")
        for name in sorted(names):
            if (left / name).read_bytes() != (right / name).read_bytes():
                raise RuntimeError("Candidate builds differ.")
            if name.endswith((".pyz", ".zip")):
                print(f"{sha256((left / name).read_bytes()).hexdigest()} {name}")
        target = left / f"lfc-foundation-{VERSION}.pyz"
        target.write_bytes(b"synthetic tamper")
        bad = subprocess.run(command + ["verify", "--output-dir", str(left),
            "--trusted-public-key", str(public), "--expected-version", VERSION,
            "--expected-commit", revision], cwd=work, capture_output=True)
        if bad.returncode != 2:
            raise RuntimeError("Tampered candidate accepted.")
        duplicate = subprocess.run(command + ["candidate", "--output-dir", str(right),
            "--test-key-root", str(key_dir), "--test-key-name", key_file.name], cwd=work, capture_output=True)
        if duplicate.returncode != 2:
            raise RuntimeError("Existing candidate directory was accepted.")
        print("Signed candidate reproducibility, verification, tamper and no-overwrite checks passed.")


if __name__ == "__main__":
    main()
