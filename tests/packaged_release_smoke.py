"""Exercise actual zipapp release adapter outside the source checkout."""
from pathlib import Path
import sys
import tempfile
from hashlib import sha256
from zipfile import ZipFile
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

sys.path.insert(0, sys.argv[1])
from lfc_foundation.release import build_manifest, sign_manifest, verify_manifest
from lfc_foundation.release.manifest import artifact_names
from lfc_foundation.security import SecretValue
from lfc_foundation.version import VERSION

with tempfile.TemporaryDirectory() as temp:
    root = Path(temp)
    package, bundle = artifact_names(VERSION)
    (root / package).write_bytes(Path(sys.argv[1]).read_bytes())
    with ZipFile(root / bundle, "w") as archive:
        archive.writestr("requirements-offline-linux-x64.lock", b"synthetic")
        archive.writestr("registry/dependencies.json", b"synthetic")
    digest = sha256(b"synthetic").hexdigest()
    revision = "a" * 40
    raw = build_manifest(root, version=VERSION, source_commit=revision,
        dependencies_sha256=digest, compatibility_sha256=digest, profile="test")
    key = Ed25519PrivateKey.generate()
    signature = sign_manifest(raw, SecretValue(key.private_bytes_raw()), profile="test")
    verified = verify_manifest(root, raw, signature, key.public_key().public_bytes_raw(),
                               expected_version=VERSION, expected_commit=revision)
    if verified["version"] != VERSION:
        raise RuntimeError("Packaged release verification failed.")
print("Packaged Ed25519 candidate signature and verification passed.")
