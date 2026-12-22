from pathlib import Path
from hashlib import sha256
import json
import sys
import tempfile
import unittest
from zipfile import ZipFile
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
from consume_pin import parse_pin, verify_pin

VERSION = "0.1.0-dev.19"


class ConsumerPinTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        names = [f"lfc-foundation-{VERSION}.pyz", f"lfc-foundation-{VERSION}-shared.zip"]
        artifacts = []
        (self.root / names[0]).write_bytes(b"synthetic package")
        with ZipFile(self.root / names[1], "w") as archive:
            archive.writestr("requirements-offline-linux-x64.lock", b"lock")
            archive.writestr("registry/dependencies.json", b"registry")
            archive.writestr("registry/consumer-compatibility.json", b"matrix")
        for name in names:
            payload = (self.root / name).read_bytes()
            artifacts.append({"name": name, "size": len(payload), "sha256": sha256(payload).hexdigest()})
        self.pin = {"schema_version": 1, "provider": "LFC-Foundation", "consumer": "LFC-Staff-System",
                    "status": "development-only", "version": VERSION, "source_commit": "a"*40,
                    "dependencies_sha256": sha256(b"lock").hexdigest(), "compatibility_sha256": sha256(b"registry").hexdigest(), "matrix_sha256": sha256(b"matrix").hexdigest(),
                    "artifacts": artifacts, "required_capabilities": ["python-core"]}

    def parse(self):
        return parse_pin(json.dumps(self.pin).encode(), "LFC-Staff-System")

    def test_exact_pin(self):
        self.assertEqual(len(verify_pin(self.root, self.parse())), 2)

    def test_bad_consumer_status_and_artifact_name(self):
        for key, bad in (("consumer", "LFC-Android"), ("status", "released"), ("version", "1.0.0")):
            old = self.pin[key]; self.pin[key] = bad
            with self.assertRaises(ValueError):
                self.parse()
            self.pin[key] = old
        self.pin["artifacts"][0]["name"] = "../outside"
        with self.assertRaises(ValueError):
            self.parse()

    def test_wrong_evidence_digest(self):
        self.pin['matrix_sha256'] = 'a' * 64
        with self.assertRaises(ValueError):
            verify_pin(self.root, self.parse())

    def test_wrong_artifact_and_symlink(self):
        pin = self.parse()
        path = self.root / pin["artifacts"][0]["name"]
        path.write_bytes(b"modified")
        with self.assertRaises(ValueError):
            verify_pin(self.root, pin)
        path.unlink()
        path.symlink_to(self.root / pin["artifacts"][1]["name"])
        with self.assertRaises(OSError):
            verify_pin(self.root, pin)
