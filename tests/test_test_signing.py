"""Disposable synthetic key admission and exact public trust tests."""
from hashlib import sha256
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase,main
from unittest.mock import patch
import os
import sys

ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/"src"),str(ROOT/"scripts")]
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from lfc_foundation.ecosystem.native_p256 import ORDER,public_point
from lfc_foundation.ecosystem.manifest import ReleaseError
from bench_update.test_signing import read_test_signer
from bench_update.atomic_publish import publish_no_replace


def write_key(path,raw):
    fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
    with os.fdopen(fd,"wb") as out:out.write(raw)
    return path


class Signing(TestCase):
    def test_atomic_no_replace(self):
        with TemporaryDirectory() as td:
            root=Path(td);stage=root/"stage";stage.mkdir()
            (stage/"content").write_bytes(b"synthetic data")
            output=root/"output";output.mkdir()
            inode=output.stat().st_ino
            with self.assertRaises(ReleaseError):publish_no_replace(stage,output)
            self.assertEqual(output.stat().st_ino,inode)
            self.assertEqual(list(output.iterdir()),[])
            self.assertTrue((stage/"content").is_file())
            output.rmdir()
            with patch("bench_update.atomic_publish.ctypes.CDLL",side_effect=OSError("unsupported")):
                with self.assertRaises(ReleaseError):publish_no_replace(stage,output)
            self.assertFalse(output.exists())
            self.assertTrue((stage/"content").is_file())
            publish_no_replace(stage,output)
            self.assertFalse(stage.exists())
            self.assertEqual((output/"content").read_bytes(),b"synthetic data")

    def test_exact_ed_and_p256_trust(self):
        with TemporaryDirectory() as td:
            root=Path(td)
            ed=Ed25519PrivateKey.generate();p256=ec.generate_private_key(ec.SECP256R1())
            ef=write_key(root/"ed.key",ed.private_bytes_raw())
            pf=write_key(root/"p256.key",p256.private_numbers().private_value.to_bytes(32,"big"))
            epin=sha256(ed.public_key().public_bytes_raw()).hexdigest()
            ppin=sha256(public_point(p256)).hexdigest()
            e=read_test_signer(ef,epin);p=read_test_signer(pf,ppin,kind="p256")
            ed.public_key().verify(e.sign(b"fixture"),b"fixture")
            self.assertEqual(public_point(p),public_point(p256))
            for bad in ("0"*64,epin.upper(),"",None):
                with self.assertRaises(ReleaseError):read_test_signer(ef,bad)
            for i,scalar in enumerate((0,ORDER,2**256-1)):
                f=write_key(root/f"invalid-{i}",scalar.to_bytes(32,"big"))
                with self.assertRaises(ReleaseError):read_test_signer(f,ppin,kind="p256")

    def test_unsafe_paths_and_filetypes(self):
        with TemporaryDirectory() as td:
            root=Path(td);ed=Ed25519PrivateKey.generate();raw=ed.private_bytes_raw()
            pin=sha256(ed.public_key().public_bytes_raw()).hexdigest()
            f=write_key(root/"seed",raw)
            for mode in (0o400,0o644,0o660,0o700,0o4600):
                f.chmod(mode)
                with self.assertRaises(ReleaseError):read_test_signer(f,pin)
            f.chmod(0o600)
            directory=root/"shared";directory.mkdir(mode=0o755)
            bad=write_key(directory/"seed",raw)
            with self.assertRaises(ReleaseError):read_test_signer(bad,pin)
            symlink=root/"alias";symlink.symlink_to(f)
            with self.assertRaises(ReleaseError):read_test_signer(symlink,pin)
            private=root/"private";private.mkdir(mode=0o700)
            pf=write_key(private/"seed",raw)
            alias=root/"parent-alias";alias.symlink_to(private,target_is_directory=True)
            with self.assertRaises(ReleaseError):read_test_signer(alias/"seed",pin)
            with self.assertRaises(ReleaseError):read_test_signer(private/".."/"seed",pin)
            hard=root/"hard";os.link(f,hard)
            for path in (hard,f):
                with self.assertRaises(ReleaseError):read_test_signer(path,pin)
            hard.unlink()
            fifo=root/"fifo";os.mkfifo(fifo,0o600)
            with self.assertRaises(ReleaseError):read_test_signer(fifo,pin)
            with self.assertRaises(ReleaseError):read_test_signer(directory,pin)
            for i,b in enumerate((b"x"*31,b"x"*33,b"")):
                file=write_key(root/f"size-{i}",b)
                with self.assertRaises(ReleaseError):read_test_signer(file,pin)
            for forbidden in ((root,), (f,), (root.parent,)):
                with self.assertRaises(ReleaseError):read_test_signer(f,pin,forbidden=forbidden)
            # Canonical forbidden directory aliases also block.
            with self.assertRaises(ReleaseError):read_test_signer(pf,pin,forbidden=(alias,))
            self.assertEqual(read_test_signer(f,pin).public_key().public_bytes_raw(),ed.public_key().public_bytes_raw())


if __name__=="__main__":main()
