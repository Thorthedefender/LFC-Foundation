from hashlib import sha256
from pathlib import Path
import tempfile
import unittest
from zipfile import ZipFile

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from lfc_foundation.release import build_manifest, parse_manifest, sign_manifest, verify_manifest, ReleaseError
from lfc_foundation.release.manifest import artifact_names
from lfc_foundation.security import SecretValue
from lfc_foundation.values import encode_canonical

VERSION = "0.1.0-dev.15"
COMMIT = "a" * 40
DIGEST = sha256(b"synthetic").hexdigest()


class ReleaseTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.names = artifact_names(VERSION)
        (self.root / self.names[0]).write_bytes(b"synthetic Python package")
        with ZipFile(self.root / self.names[1], "w") as archive:
            archive.writestr("requirements-offline-linux-x64.lock", b"synthetic")
            archive.writestr("registry/dependencies.json", b"synthetic")
        self.key = Ed25519PrivateKey.generate()
        self.secret = SecretValue(self.key.private_bytes_raw())
        self.public = self.key.public_key().public_bytes_raw()

    def manifest(self, **overrides):
        kwargs = dict(version=VERSION, source_commit=COMMIT, dependencies_sha256=DIGEST,
                      compatibility_sha256=DIGEST, profile="test")
        kwargs.update(overrides)
        return build_manifest(self.root, **kwargs)

    def verify(self, raw, signature, **overrides):
        kwargs = dict(expected_version=VERSION, expected_commit=COMMIT, public_key=self.public)
        kwargs.update(overrides)
        return verify_manifest(self.root, raw, signature, **kwargs)

    def test_deterministic_signature_and_manifest(self):
        raw = self.manifest()
        self.assertEqual(raw, self.manifest())
        signature = sign_manifest(raw, self.secret, profile="test")
        self.assertEqual(signature, sign_manifest(raw, self.secret, profile="test"))
        self.assertEqual(self.verify(raw, signature)["status"], "development-candidate")

    def test_wrong_trust_key_signature_and_pin(self):
        raw = self.manifest()
        signature = sign_manifest(raw, self.secret, profile="test")
        for kwargs in ({"public_key": Ed25519PrivateKey.generate().public_key().public_bytes_raw()},
                       {"expected_version": "0.1.0-dev.14"}, {"expected_commit": "b" * 40}):
            with self.subTest(kwargs=kwargs), self.assertRaises(ReleaseError):
                self.verify(raw, signature, **kwargs)
        with self.assertRaises(ReleaseError):
            self.verify(raw, bytes(64))

    def test_artifact_tamper_and_missing(self):
        raw = self.manifest()
        signature = sign_manifest(raw, self.secret, profile="test")
        (self.root / self.names[0]).write_bytes(b"tampered")
        with self.assertRaises(ReleaseError):
            self.verify(raw, signature)
        (self.root / self.names[1]).unlink()
        with self.assertRaises(ReleaseError):
            self.verify(raw, signature)

    def test_symlink_rejected(self):
        path = self.root / self.names[0]
        path.unlink()
        path.symlink_to(self.root / self.names[1])
        with self.assertRaises(ReleaseError):
            self.manifest()

    def test_noncanonical_and_traversal(self):
        raw = self.manifest()
        for value in (b" " + raw, b'{"schema_version":1,"schema_version":1}'):
            with self.assertRaises(ReleaseError):
                parse_manifest(value)
        data = parse_manifest(raw)
        data["artifacts"][0]["name"] = "../outside"
        with self.assertRaises(ReleaseError):
            parse_manifest(encode_canonical(data))

    def test_signed_but_mismatched_evidence_digest(self):
        raw = self.manifest(dependencies_sha256="d" * 64)
        signature = sign_manifest(raw, self.secret, profile="test")
        with self.assertRaises(ReleaseError):
            self.verify(raw, signature)

    def test_context_tamper_and_no_production(self):
        raw = self.manifest()
        signature = sign_manifest(raw, self.secret, profile="test")
        data = parse_manifest(raw)
        data["dependencies_sha256"] = "c" * 64
        with self.assertRaises(ReleaseError):
            self.verify(encode_canonical(data), signature)
        with self.assertRaises(ReleaseError):
            self.manifest(profile="production")
        with self.assertRaises(ReleaseError):
            sign_manifest(raw, self.secret, profile="production")
        with self.assertRaises(ReleaseError):
            self.manifest(version="1.0.0")
        with self.assertRaises(ReleaseError):
            sign_manifest(raw, SecretValue(b"not-a-key"), profile="test")
