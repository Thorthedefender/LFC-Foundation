"""Bounded, explicit manual fallback for the disposable private TEST connector.

A short code is not a bearer/session token. Caller serializes every operation
under AccountPairing's existing lock. The long challenge remains the default.
"""
from dataclasses import dataclass, field
from hmac import compare_digest, digest
import secrets

from ..identity.errors import IdentityError

# Audience prefix is public; the remaining eight digits are uniformly random.
_PREFIX = {"windows-staff": "1", "android-attendee": "2", "android-staff": "3"}
MANUAL_ATTEMPTS = 5
MAX_ISSUANCES = 128


def _deny():
    raise IdentityError("CONNECT_DENIED", "Account connection proof denied.")


def is_manual_code(value):
    return type(value) is str and len(value) == 9 and value.isascii() and value.isdigit()


@dataclass
class _Challenge:
    fingerprint: bytes = field(repr=False)
    payload: object = field(repr=False)
    deadline: float
    failures: int = 0


class ManualPairing:
    """Single live short challenge per lane, no persistence, no raw code storage."""

    def __init__(self, client):
        self._prefix = _PREFIX.get(client)
        self._key = secrets.token_bytes(32)
        self._issued = set()
        self._challenge = None

    @property
    def supported(self):
        return self._prefix is not None

    def _fingerprint(self, code):
        return digest(self._key, code.encode("ascii"), "sha256")

    def invalidate(self):
        self._challenge = None

    def issue(self, payload, now, lifetime):
        # Never pick an old code again during this gateway lifetime. Reissue
        # revokes the old challenge even if the random generator/cap fails.
        self.invalidate()
        if self._prefix is None or len(self._issued) >= MAX_ISSUANCES:
            _deny()
        for _ in range(8):
            value = self._prefix + f"{secrets.randbelow(100_000_000):08d}"
            fingerprint = self._fingerprint(value)
            if fingerprint not in self._issued:
                self._issued.add(fingerprint)
                self._challenge = _Challenge(fingerprint, payload, now + lifetime)
                return value
        _deny()

    def consume(self, code, now):
        if not is_manual_code(code):
            _deny()
        challenge = self._challenge
        if challenge is None or now >= challenge.deadline:
            self.invalidate()
            _deny()
        candidate = self._fingerprint(code)
        if not compare_digest(candidate, challenge.fingerprint):
            challenge.failures += 1
            if challenge.failures >= MANUAL_ATTEMPTS:
                self.invalidate()
            _deny()
        # Consume before any owning authority call, including a denied one.
        self.invalidate()
        return challenge.payload
