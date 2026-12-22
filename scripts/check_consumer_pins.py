"""Build exact test candidate and verify all five generated pins independently."""
from hashlib import sha256
from pathlib import Path
import os
import subprocess
import sys
import tempfile
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from build import ROOT, VERSION
from build_shared import git_bytes
from export_consumer_pin import make_pin
from consume_pin import CONSUMERS, parse_pin, verify_pin


def main():
    commit = git_bytes(ROOT, "rev-parse", "HEAD").decode().strip()
    with tempfile.TemporaryDirectory(prefix="lfc-consumer-pin-check-") as scratch:
        root = Path(scratch)
        keys = root / "keys"; keys.mkdir(mode=0o700)
        private = Ed25519PrivateKey.generate()
        key = keys / "key"; key.write_bytes(private.private_bytes_raw()); key.chmod(0o600)
        public = private.public_key().public_bytes_raw()
        candidate = root / "candidate"
        subprocess.run([sys.executable, str(ROOT / "scripts/release.py"), "candidate",
            "--output-dir", str(candidate), "--test-key-root", str(keys), "--test-key-name", "key"],
            check=True, cwd=root)
        for consumer in sorted(CONSUMERS):
            raw = make_pin(candidate, public, commit, consumer)
            pin = parse_pin(raw, consumer)
            artifacts = verify_pin(candidate, pin)
            if len(artifacts) != 2 or pin["version"] != VERSION:
                raise RuntimeError("Consumer pin failure.")
            print(consumer, VERSION, commit, sha256(raw).hexdigest(), "artifact pin verified; runtime pending")
        # Tamper only disposable candidate copy; consumer pin rejects independently.
        (candidate / f"lfc-foundation-{VERSION}.pyz").write_bytes(b"synthetic corruption")
        try:
            verify_pin(candidate, pin)
        except ValueError:
            pass
        else:
            raise RuntimeError("Modified candidate accepted.")
    print("Five development pins and negative artifact verification passed; no product release.")


if __name__ == "__main__":
    main()
