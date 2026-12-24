"""Observed USB-mode and path/hash transcription check; never signature authority."""
from hashlib import sha256
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch
import sys,unittest
from subprocess import run
ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/"scripts"))
from test_transfer_preflight import review,FIELDS


class TransferPreflightTests(unittest.TestCase):
    def setUp(self):
        self.temp=TemporaryDirectory();self.addCleanup(self.temp.cleanup)
        self.root=Path(self.temp.name)/"public-transfer";self.root.mkdir()
        self.pins={}
        for i,(field,(folder,name,limit,size)) in enumerate(FIELDS.items(),1):
            parent=self.root/folder if folder else self.root
            if folder:parent.mkdir(mode=0o700)
            raw=bytes([i])*(size or 20)
            (parent/name).write_bytes(raw)
            self.pins[field]=sha256(raw).hexdigest()

    def snapshot(self):
        return {str(p.relative_to(self.root)):(p.stat().st_mode,p.read_bytes() if p.is_file() else None)
                for p in self.root.rglob("*")}

    def test_match_no_signature_no_changes(self):
        before=self.snapshot();r=review(self.root,self.pins)
        self.assertEqual(r["status"],"input-pins-match")
        self.assertFalse(r["signature_verified"]);self.assertFalse(r["activation_authorized"])
        self.assertEqual(before,self.snapshot())

    def test_flash_group_permission_reports_without_read_or_repair(self):
        candidate=self.root/"lfc-r3-anchor";candidate.chmod(0o775)
        before=self.snapshot()
        from test_transfer_preflight import read_artifact
        with patch("test_transfer_preflight.read_artifact",wraps=read_artifact) as read:
            result=review(self.root,self.pins)
            self.assertFalse(any(c.args[0]==candidate for c in read.call_args_list))
        self.assertEqual(result["checks"]["anchor_manifest_sha256"]["observed_mode"],"0775")
        self.assertEqual(result["checks"]["anchor_manifest_sha256"]["status"],"private-directory-required")
        self.assertEqual(before,self.snapshot())

    def test_path_in_digest_denied_before_any_io(self):
        pins=dict(self.pins,ed25519_public_sha256=str(self.root/"release-ed25519.pub"))
        with patch("test_transfer_preflight.read_artifact") as read:
            with self.assertRaises(ValueError):review(self.root,pins)
            read.assert_not_called()

    def test_wrong_digest_and_key_size(self):
        pins=dict(self.pins,anchor_manifest_sha256="0"*64)
        (self.root/"release-ed25519.pub").write_bytes(b"x")
        r=review(self.root,pins)
        self.assertEqual(r["status"],"input-review-required")
        self.assertEqual(r["checks"]["ed25519_public_sha256"]["status"],"unexpected-public-key-length")
        self.assertEqual(r["checks"]["anchor_manifest_sha256"]["status"],"digest-mismatch")

    def test_unknown_or_private_transfer_entry_denied_without_read(self):
        (self.root/"unexpected.seed").write_bytes(b"synthetic not a key")
        with patch("test_transfer_preflight.read_artifact") as read:
            with self.assertRaises(ValueError):review(self.root,self.pins)
            read.assert_not_called()

    def test_symlink_and_noncanonical_denied(self):
        link=self.root.parent/"linked";link.symlink_to(self.root,target_is_directory=True)
        for path in (link,self.root/".."/self.root.name,Path(self.root.name)):
            with self.subTest(path=path),self.assertRaises(ValueError):review(path,self.pins)
        key=self.root/"native-p256.pub";raw=key.read_bytes();key.unlink()
        elsewhere=self.root.parent/"outside.pub";elsewhere.write_bytes(raw);key.symlink_to(elsewhere)
        with self.assertRaises(ValueError):review(self.root,self.pins)

    def test_missing_or_reused_independent_pins_denied(self):
        bad=dict(self.pins);bad.pop("source_manifest_sha256")
        with self.assertRaises(ValueError):review(self.root,bad)
        bad=dict(self.pins,anchor_manifest_sha256=self.pins["source_manifest_sha256"])
        with self.assertRaises(ValueError):review(self.root,bad)

    def test_cli_identifies_mistyped_field_without_echoing_path(self):
        args=[sys.executable,str(ROOT/"scripts/test_transfer_preflight.py"),str(self.root)]
        for name,value in self.pins.items():
            args.extend(["--"+name.replace("_","-"),str(self.root/"release-ed25519.pub") if name=="ed25519_public_sha256" else value])
        result=run(args,text=True,capture_output=True)
        self.assertEqual(result.returncode,2)
        self.assertIn("--ed25519-public-sha256",result.stderr)
        self.assertNotIn(str(self.root),result.stderr)
