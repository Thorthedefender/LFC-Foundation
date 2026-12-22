"""Vetted AES-GCM envelope adapter; no custom algorithm or keys on disk."""
import secrets
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from ..security import SecretValue
from ..values.serialization import MAX_BYTES
from .errors import OfflineError

_HEADER=b"LFCQ\x01"
_NONCE_BYTES=12
MAX_ENVELOPE=MAX_BYTES+len(_HEADER)+_NONCE_BYTES+16


class EnvelopeCipher:
    def __init__(self,key:SecretValue):
        if type(key) is not SecretValue or len(key.reveal_bytes())!=32:
            raise OfflineError("QUEUE_KEY","AES-256 key from approved secret adapter required.")
        self._aead=AESGCM(key.reveal_bytes())

    def encrypt(self,plaintext:bytes,aad:bytes)->bytes:
        if type(plaintext) is not bytes or len(plaintext)>MAX_BYTES or type(aad) is not bytes or not 0<len(aad)<=4096:
            raise OfflineError("QUEUE_ENVELOPE","Invalid encrypted queue bounds.")
        nonce=secrets.token_bytes(_NONCE_BYTES)
        return _HEADER+nonce+self._aead.encrypt(nonce,plaintext,_HEADER+aad)

    def decrypt(self,envelope:bytes,aad:bytes)->bytes:
        if (type(envelope) is not bytes or not len(_HEADER)+_NONCE_BYTES+16<=len(envelope)<=MAX_ENVELOPE
            or not envelope.startswith(_HEADER) or type(aad) is not bytes or not 0<len(aad)<=4096):
            raise OfflineError("QUEUE_ENVELOPE","Invalid encrypted queue envelope.")
        try:
            return self._aead.decrypt(envelope[len(_HEADER):len(_HEADER)+_NONCE_BYTES],
                                      envelope[len(_HEADER)+_NONCE_BYTES:],_HEADER+aad)
        except (InvalidTag,ValueError) as exc:
            raise OfflineError("QUEUE_INTEGRITY","Encrypted queue authenticity check failed.") from exc
