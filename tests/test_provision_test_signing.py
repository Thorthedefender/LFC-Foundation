"""Owner-local provisioning with disposable external temporary test keys only."""
from hashlib import sha256
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase,main
from unittest.mock import patch
import os
import stat
import subprocess
import sys

ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/"src"),str(ROOT/"scripts")]
from bench_update.atomic_publish import publish_no_replace
from bench_update.test_signing import read_test_signer
from lfc_foundation.ecosystem.manifest import ReleaseError
from lfc_foundation.ecosystem.native_p256 import public_point
from provision_test_signing import provision_test_signing


class Provision(TestCase):
    def test_cli_new_external_keys_and_public_only_output(self):
        with TemporaryDirectory() as td:
            root=Path(td);out=root/"keys"
            cmd=[sys.executable,str(ROOT/"scripts/provision_test_signing.py"),"--directory",str(out)]
            missing=subprocess.run(cmd,capture_output=True,text=True,timeout=20)
            self.assertNotEqual(missing.returncode,0);self.assertFalse(out.exists())
            result=subprocess.run([*cmd,"--confirm-test-only"],capture_output=True,text=True,check=True,timeout=20)
            self.assertEqual(stat.S_IMODE(out.stat().st_mode),0o700)
            files={p.name:p for p in out.iterdir()}
            self.assertEqual(set(files),{"release-ed25519.seed","native-p256.scalar","release-ed25519.pub","native-p256.pub"})
            for p in files.values():self.assertEqual(stat.S_IMODE(p.stat().st_mode),0o600)
            ed_pub=files["release-ed25519.pub"].read_bytes();p_pub=files["native-p256.pub"].read_bytes()
            epin=sha256(ed_pub).hexdigest();ppin=sha256(p_pub).hexdigest()
            self.assertEqual(result.stdout.splitlines(),[f"Ed25519 public SHA-256: {epin}",f"P-256 public SHA-256: {ppin}"])
            self.assertFalse(result.stderr)
            ed=read_test_signer(files["release-ed25519.seed"],epin)
            p256=read_test_signer(files["native-p256.scalar"],ppin,kind="p256")
            self.assertEqual(ed.public_key().public_bytes_raw(),ed_pub)
            self.assertEqual(public_point(p256),p_pub)
            snapshots={n:(p.stat().st_ino,p.read_bytes()) for n,p in files.items()}
            with self.assertRaises(ReleaseError):provision_test_signing(out,confirm_test_only=True)
            self.assertEqual({n:(p.stat().st_ino,p.read_bytes()) for n,p in files.items()},snapshots)

    def test_private_parent_source_candidate_and_collision_denied(self):
        with TemporaryDirectory() as td:
            root=Path(td);deny=root/"deny"
            with self.assertRaises(ReleaseError):provision_test_signing(deny)
            self.assertFalse(deny.exists())
            # Existing directory and dangling target symlink are never replaced.
            empty=root/"empty";empty.mkdir(mode=0o700)
            inode=empty.stat().st_ino
            with self.assertRaises(ReleaseError):provision_test_signing(empty,confirm_test_only=True)
            self.assertEqual(empty.stat().st_ino,inode)
            alias=root/"alias";alias.symlink_to(root/"absent")
            with self.assertRaises(ReleaseError):provision_test_signing(alias,confirm_test_only=True)
            self.assertTrue(alias.is_symlink())
            weak=root/"weak";weak.mkdir(mode=0o755)
            with self.assertRaises(ReleaseError):provision_test_signing(weak/"keys",confirm_test_only=True)
            private=root/"private";private.mkdir(mode=0o700)
            parent_alias=root/"parent-alias";parent_alias.symlink_to(private,target_is_directory=True)
            with self.assertRaises(ReleaseError):provision_test_signing(parent_alias/"keys",confirm_test_only=True)
            with self.assertRaises(ReleaseError):provision_test_signing(private/".."/"keys",confirm_test_only=True)
            for i,marker in enumerate((".git","manifest.json","compatibility.json","recipe.json")):
                path=root/f"source-{i}";path.mkdir(mode=0o700)
                (path/marker).write_bytes(b"synthetic marker")
                nested=path/"nested";nested.mkdir(mode=0o700)
                with self.assertRaises(ReleaseError):provision_test_signing(nested/"keys",confirm_test_only=True)
                self.assertFalse((nested/"keys").exists())
            bare=root/"bare";bare.mkdir(mode=0o700)
            for marker in ("HEAD","refs","objects"):(bare/marker).mkdir(mode=0o700)
            with self.assertRaises(ReleaseError):provision_test_signing(bare/"keys",confirm_test_only=True)
            with self.assertRaises(ReleaseError):provision_test_signing(ROOT/"must-not-create-test-signers",confirm_test_only=True)
            self.assertFalse((ROOT/"must-not-create-test-signers").exists())
            # Race after verified provisioning: empty existing target remains,
            # temporary private files are removed and never appear in destination.
            raced=root/"raced";inos=[]
            def collision(stage,dest):
                dest.mkdir(mode=0o700);inos.append(dest.stat().st_ino)
                return publish_no_replace(stage,dest)
            with patch("provision_test_signing.publish_no_replace",side_effect=collision):
                with self.assertRaises(ReleaseError):provision_test_signing(raced,confirm_test_only=True)
            self.assertEqual(raced.stat().st_ino,inos[0]);self.assertFalse(any(raced.iterdir()))
            self.assertFalse(any(root.glob(".lfc-test-signers-*")))


if __name__=="__main__":main()
