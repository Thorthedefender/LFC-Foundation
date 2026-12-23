"""Read explicitly provisioned, externally held TEST-only signing material.

This module never generates/persists owner keys or derives trust from incoming
release files. The caller must provide an independent expected public digest.
"""
from hashlib import sha256
from pathlib import Path
import hmac
import os
import re
import stat

from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from lfc_foundation.ecosystem.manifest import ReleaseError
from lfc_foundation.ecosystem.native_p256 import ORDER, public_point

_HEX=re.compile(r"[a-f0-9]{64}")
_SOURCE=Path(__file__).resolve().parents[2]


def _overlap(path,other):
    return path==other or path in other.parents or other in path.parents


def _private_seed(path, forbidden):
    """Read exact 32 bytes from a canonical private single-link descriptor."""
    try:
        path=Path(path).absolute()
        if path.resolve(strict=True)!=path:
            raise ReleaseError("Canonical private test signer file required")
        for root in (_SOURCE,*forbidden):
            other=Path(root).absolute().resolve(strict=False)
            if _overlap(path,other):
                raise ReleaseError("Test signer must be held outside release inputs and outputs")
        flags=os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW
        parent_fd=os.open(path.parent,flags)
        try:
            info=os.fstat(parent_fd)
            if not stat.S_ISDIR(info.st_mode) or info.st_uid!=os.geteuid() or info.st_mode&0o077:
                raise ReleaseError("Private owner test signer directory required")
            fd=os.open(path.name,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK,dir_fd=parent_fd)
            try:
                before=os.fstat(fd)
                if (not stat.S_ISREG(before.st_mode) or before.st_uid!=os.geteuid()
                        or stat.S_IMODE(before.st_mode)!=0o600 or before.st_nlink!=1 or before.st_size!=32):
                    raise ReleaseError("Private regular 0600 single-link test signer required")
                with os.fdopen(fd,"rb",closefd=False) as stream:
                    raw=stream.read(33)
                after=os.fstat(fd)
                # atime may change on a legitimate read; identity and all
                # security/size/content timestamps must remain unchanged.
                if (len(raw)!=32 or any(getattr(before,k)!=getattr(after,k) for k in
                        ("st_dev","st_ino","st_mode","st_uid","st_gid","st_nlink","st_size","st_mtime_ns","st_ctime_ns"))):
                    raise ReleaseError("Test signer changed while reading")
                return raw
            finally:os.close(fd)
        finally:os.close(parent_fd)
    except ReleaseError:
        raise
    except (OSError,TypeError,ValueError,RuntimeError) as exc:
        raise ReleaseError("Private test signer unavailable") from None


def read_test_signer(path,expected_public_sha256,*,kind="ed25519",forbidden=()):
    """Return a signing object after exact raw key and independent public pin checks.

    Ed25519 pin is SHA-256 of 32 raw public bytes; P-256 pin is SHA-256 of
    the 65-byte X9.62 uncompressed point. Both private file formats are
    exactly 32 raw bytes, not PEM, hexadecimal text or platform key stores.
    """
    if (type(expected_public_sha256) is not str or not _HEX.fullmatch(expected_public_sha256)
            or kind not in ("ed25519","p256")):
        raise ReleaseError("Independent exact test signer public digest required")
    raw=_private_seed(path,tuple(forbidden))
    if kind=="ed25519":
        signer=Ed25519PrivateKey.from_private_bytes(raw)
        public=signer.public_key().public_bytes_raw()
    else:
        scalar=int.from_bytes(raw,"big")
        if not 0<scalar<ORDER:
            raise ReleaseError("Invalid P-256 test signer scalar")
        signer=ec.derive_private_key(scalar,ec.SECP256R1())
        public=public_point(signer)
    if not hmac.compare_digest(sha256(public).hexdigest(),expected_public_sha256):
        raise ReleaseError("Independent test signer public digest mismatch")
    return signer
