"""Explicitly provision a new, externally held TEST-only signing key pair.

Run only on the owner's local trusted device. This command never contacts a
remote service, provisions production credentials or publishes a release.
"""
from argparse import ArgumentParser
from hashlib import sha256
from pathlib import Path
from tempfile import TemporaryDirectory
import os
import stat

from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from build import ROOT
from lfc_foundation.ecosystem.engine import sync_dir
from lfc_foundation.ecosystem.manifest import ReleaseError
from lfc_foundation.ecosystem.native_p256 import public_point
from bench_update.atomic_publish import publish_no_replace
from bench_update.test_signing import read_test_signer


def _present(path):
    try:path.lstat()
    except FileNotFoundError:return False
    return True


def _git_marker(ancestor):
    marker=ancestor/".git"
    try:info=marker.lstat()
    except FileNotFoundError:return False
    # Git worktree files, symlinks and populated .git directories are all
    # excluded. An empty ordinary directory is not a Git checkout (some
    # sandbox mount points reserve an empty .git directory).
    return not stat.S_ISDIR(info.st_mode) or any(marker.iterdir())


def _external_directory(directory):
    path=Path(directory).absolute()
    try:
        if not path.name or path.parent.resolve(strict=True)!=path.parent:
            raise ReleaseError("Canonical external test signer directory required")
        info=path.parent.stat()
        if (not stat.S_ISDIR(info.st_mode) or info.st_uid!=os.geteuid()
                or stat.S_IMODE(info.st_mode)!=0o700):
            raise ReleaseError("Existing owner-private 0700 test signer parent required")
        if _present(path):
            raise ReleaseError("New test signer directory required")
        source=ROOT.resolve()
        if (path==source or source in path.parents or path in source.parents
                or path==Path("/workspace") or Path("/workspace") in path.parents):
            raise ReleaseError("Test signer directory must be outside the source tree")
        # Reject ordinary and bare Git checkouts and existing candidate/recipe
        # paths, including marker symlinks. Never put private keys in a release.
        for ancestor in path.parents:
            if (_git_marker(ancestor) or any(_present(ancestor/name) for name in
                    ("manifest.json","compatibility.json","recipe.json"))
                    or all(_present(ancestor/name) for name in ("HEAD","objects","refs"))):
                raise ReleaseError("Test signer directory must be outside repositories and release inputs")
        return path
    except ReleaseError:
        raise
    except (OSError,RuntimeError,ValueError):
        raise ReleaseError("External private test signer directory unavailable") from None


def _write_private(path,raw):
    fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
    with os.fdopen(fd,"wb") as output:
        os.fchmod(output.fileno(),0o600)
        output.write(raw);output.flush();os.fsync(output.fileno())


def provision_test_signing(directory,*,confirm_test_only=False):
    """Return only independently retainable public digests, never private bytes."""
    if confirm_test_only is not True:
        raise ReleaseError("Explicit TEST-only signing provisioning required")
    target=_external_directory(directory)
    with TemporaryDirectory(prefix=".lfc-test-signers-",dir=target.parent) as temporary:
        stage=Path(temporary)
        stage.chmod(0o700)
        ed=Ed25519PrivateKey.generate()
        p256=ec.generate_private_key(ec.SECP256R1())
        ed_seed=ed.private_bytes_raw()
        scalar=p256.private_numbers().private_value.to_bytes(32,"big")
        if ed_seed==scalar:
            raise ReleaseError("Separate independent TEST keys required")
        ed_public=ed.public_key().public_bytes_raw()
        p_public=public_point(p256)
        ed_digest=sha256(ed_public).hexdigest()
        p_digest=sha256(p_public).hexdigest()
        for name,raw in (("release-ed25519.seed",ed_seed),("native-p256.scalar",scalar),
                         ("release-ed25519.pub",ed_public),("native-p256.pub",p_public)):
            _write_private(stage/name,raw)
        # Validate using the exact assembly/evidence admission path before publish.
        read_test_signer(stage/"release-ed25519.seed",ed_digest)
        read_test_signer(stage/"native-p256.scalar",p_digest,kind="p256")
        sync_dir(stage)
        publish_no_replace(stage,target)
    return {"ed25519_public_sha256":ed_digest,"p256_public_sha256":p_digest}


def main():
    parser=ArgumentParser(description=__doc__)
    parser.add_argument("--directory",type=Path,required=True)
    parser.add_argument("--confirm-test-only",action="store_true",required=True)
    args=parser.parse_args()
    try:pins=provision_test_signing(args.directory,confirm_test_only=args.confirm_test_only)
    except (ReleaseError,OSError):parser.error("Private TEST-only signer provisioning denied or unavailable.")
    print("Ed25519 public SHA-256:",pins["ed25519_public_sha256"])
    print("P-256 public SHA-256:",pins["p256_public_sha256"])


if __name__=="__main__":main()
