"""Audited Ed25519 adapter; independent trust anchor and exact release pin required."""
from __future__ import annotations
from pathlib import Path
from hashlib import sha256
from io import BytesIO
from zipfile import ZipFile, BadZipFile, ZIP_STORED
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from .artifacts import ReleaseError, describe, read_artifact
from .manifest import parse_manifest, artifact_names
from ..security import SecretValue

_DOMAIN = b"LFC-Foundation/test-release-manifest/v1\0"


def sign_manifest(raw: bytes, key: SecretValue, *, profile: str) -> bytes:
    if profile != "test" or type(key) is not SecretValue:
        raise ReleaseError("Test profile and explicit secret key required.")
    parse_manifest(raw)
    try:
        signer = Ed25519PrivateKey.from_private_bytes(key.reveal_bytes())
        return signer.sign(_DOMAIN + raw)
    except ValueError as exc:
        raise ReleaseError("Invalid release signing key.") from exc


def verify_manifest(root: Path, raw: bytes, signature: bytes, public_key: bytes, *,
                    expected_version: str, expected_commit: str) -> dict:
    manifest = parse_manifest(raw)
    if manifest["version"] != expected_version or manifest["source_commit"] != expected_commit:
        raise ReleaseError("Candidate pin mismatch.")
    if type(signature) is not bytes or len(signature) != 64 or type(public_key) is not bytes or len(public_key) != 32:
        raise ReleaseError("Invalid signature or trusted public key.")
    try:
        Ed25519PublicKey.from_public_bytes(public_key).verify(signature, _DOMAIN + raw)
    except (ValueError, InvalidSignature) as exc:
        raise ReleaseError("Candidate signature verification failed.") from exc
    if describe(root, artifact_names(expected_version)) != manifest["artifacts"]:
        raise ReleaseError("Candidate artifact integrity verification failed.")
    # Bind the declared lock and compatibility evidence to the actual authenticated bundle.
    bundle = read_artifact(root, artifact_names(expected_version)[1])
    if sha256(bundle).hexdigest() != manifest["artifacts"][1]["sha256"]:
        raise ReleaseError("Shared bundle changed during verification.")
    try:
        with ZipFile(BytesIO(bundle)) as archive:
            entries = archive.infolist()
            if len({entry.filename for entry in entries}) != len(entries):
                raise ReleaseError("Duplicate bundle member.")
            for name, field in (("requirements-offline-linux-x64.lock", "dependencies_sha256"),
                                ("registry/dependencies.json", "compatibility_sha256")):
                info = archive.getinfo(name)
                if info.compress_type != ZIP_STORED or not 0 < info.file_size <= 1024 * 1024:
                    raise ReleaseError("Invalid candidate evidence member.")
                if sha256(archive.read(info)).hexdigest() != manifest[field]:
                    raise ReleaseError("Candidate evidence digest mismatch.")
    except (KeyError, BadZipFile, RuntimeError, OSError) as exc:
        raise ReleaseError("Invalid shared artifact.") from exc
    return manifest
