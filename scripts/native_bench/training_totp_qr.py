"""Local-only synthetic Staff authenticator setup QR. No network or files."""
from base64 import b32encode
from hashlib import sha256
from pathlib import Path
from urllib.parse import quote
import re

from .pairing_qr import SOURCE_SHA256

ISSUER="LFC TEST"


def _uri(handle,seed):
    if type(handle) is not str or not re.fullmatch(r"test-[a-z0-9][a-z0-9._-]{2,31}",handle) or type(seed) is not bytes or len(seed)!=32:
        raise ValueError("Explicit synthetic Staff training identity required")
    label=quote(ISSUER,safe="")+":"+quote(handle,safe="")
    secret=b32encode(seed).decode("ascii").rstrip("=")
    return f"otpauth://totp/{label}?secret={secret}&issuer={quote(ISSUER,safe='')}&algorithm=SHA1&digits=6&period=30"


def matrix(handle,seed):
    path=Path(__file__).resolve().parent/"vendor/qrcodegen.py"
    if path.is_symlink() or sha256(path.read_bytes()).hexdigest()!=SOURCE_SHA256:
        raise ValueError("Unreviewed QR encoder source")
    from .vendor.qrcodegen import QrCode
    qr=QrCode.encode_text(_uri(handle,seed),QrCode.Ecc.MEDIUM)
    size=qr.get_size()
    if not 21<=size<=77:raise ValueError("Synthetic authenticator QR size limit")
    return tuple(tuple(qr.get_module(x,y) for x in range(-4,size+4)) for y in range(-4,size+4))


def terminal(handle,seed):
    rows=matrix(handle,seed);blank=(False,)*len(rows)
    def cell(a,b):return "█" if a and b else "▀" if a else "▄" if b else " "
    return "\n".join("\x1b[30;47m"+"".join(cell(a,b) for a,b in zip(rows[i],rows[i+1] if i+1<len(rows) else blank))+"\x1b[0m"
                     for i in range(0,len(rows),2))
