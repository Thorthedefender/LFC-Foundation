"""Synthetic connector proof-of-possession boundary, NOT an HTTP or enrollment service.

Peer IPv6 MUST come from the authenticated transport socket, not a request header.
Each challenge is bound to the exact owner proof, target request and registered
device. It grants no operation permission; the owning provider must decide that.
"""
from dataclasses import dataclass, field
from hashlib import sha256
from ipaddress import IPv6Address
from threading import Lock
from time import monotonic
import json
import re
import secrets

from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

from .claims import validate_token
from .errors import IdentityError
from .owner import OWNER_AUDIENCES, OwnerIdentityValidator
from ..config import Config, validate_config
from ..values import parse_id

CHALLENGE_SECONDS = 60
_HEX = re.compile(r"[a-f0-9]{64}")


def _deny():
    raise IdentityError("OWNER_DEVICE_DENIED", "Registered owner device proof denied.")


def _peer(value):
    try:
        if type(value) is not str or "%" in value:
            _deny()
        peer = IPv6Address(value)
        if (peer.ipv4_mapped or peer.is_multicast or peer.is_unspecified or
                peer.is_link_local or peer.is_loopback):
            _deny()
        return str(peer)
    except ValueError:
        _deny()


def _request(value):
    if type(value) is not str or _HEX.fullmatch(value) is None:
        _deny()
    return value


def _key(der):
    if type(der) is not bytes or not 1 <= len(der) <= 256:
        _deny()
    try:
        key = serialization.load_der_public_key(der)
        if (not isinstance(key, ec.EllipticCurvePublicKey) or not isinstance(key.curve, ec.SECP256R1)
                or key.public_bytes(serialization.Encoding.DER,
                                    serialization.PublicFormat.SubjectPublicKeyInfo) != der):
            _deny()
        return key
    except (ValueError, TypeError, UnsupportedAlgorithm):
        _deny()


@dataclass(frozen=True)
class OwnerDevice:
    device_id: str
    actor_id: str = field(repr=False)
    audience: str
    ipv6: str = field(repr=False)
    public_key_der: bytes = field(repr=False)

    def __post_init__(self):
        parse_id(self.device_id)
        parse_id(self.actor_id)
        if type(self.audience) is not str or self.audience not in OWNER_AUDIENCES:
            _deny()
        object.__setattr__(self, "ipv6", _peer(self.ipv6))
        _key(self.public_key_der)

    @property
    def fingerprint(self):
        return sha256(self.public_key_der).hexdigest()


@dataclass(frozen=True)
class DeviceChallenge:
    challenge_id: str
    message: bytes = field(repr=False)


@dataclass(frozen=True)
class _Pending:
    device: OwnerDevice
    proof_hash: str
    request_hash: str
    message: bytes
    deadline: float


class OwnerDeviceGate:
    """Bounded, in-memory test gate; local approved device inventory is injected.
    No remote enrollment, tokens in logs, wildcard IP, proxy headers, or fallback.
    """

    def __init__(self, config, identity, devices, *, clock=monotonic, capacity=128):
        if (type(config) is not Config or config.profile != "test" or
                type(identity) is not OwnerIdentityValidator or
                type(capacity) is not int or not 1 <= capacity <= 1024 or
                not callable(clock)):
            _deny()
        validate_config({"schema_version": config.schema_version, "profile": config.profile,
                         "log_level": config.log_level})
        if type(devices) not in (tuple, list) or not 1 <= len(devices) <= 64:
            _deny()
        self._devices = {}
        keys = set()
        for device in devices:
            if (type(device) is not OwnerDevice or device.audience != identity.trust.audience
                    or device.device_id in self._devices or device.fingerprint in keys):
                _deny()
            self._devices[device.device_id] = device
            keys.add(device.fingerprint)
        self._identity, self._clock, self._capacity = identity, clock, capacity
        self._pending = {}
        self._lock = Lock()

    @property
    def audience(self):
        return self._identity.trust.audience

    def _check(self, device_id, peer, token):
        # The identity validator rechecks owning actor binding and fresh MFA.
        if type(device_id) is not str:
            _deny()
        principal = self._identity.authenticate(token)
        device = self._devices.get(device_id)
        if (device is None or principal.actor_id != device.actor_id or
                principal.audience != device.audience or _peer(peer) != device.ipv6):
            _deny()
        return device, principal

    def start(self, device_id, peer, token, request_sha256):
        token = validate_token(token)
        request_sha256 = _request(request_sha256)
        with self._lock:
            device, _ = self._check(device_id, peer, token)
            now = self._clock()
            self._pending = {k: v for k, v in self._pending.items() if v.deadline > now}
            if len(self._pending) >= self._capacity:
                _deny()
            challenge_id = secrets.token_hex(32)
            if challenge_id in self._pending:
                _deny()
            proof_hash = sha256(token.encode("ascii")).hexdigest()
            # Canonical ASCII JSON, domain separated; private bearer never included.
            message = b"LFC-OWNER-DEVICE-V1\n" + json.dumps({
                "challenge": challenge_id, "device": device.device_id,
                "audience": device.audience, "peer_ipv6": device.ipv6,
                "spki_sha256": device.fingerprint, "proof_sha256": proof_hash,
                "request_sha256": request_sha256,
            }, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("ascii")
            self._pending[challenge_id] = _Pending(device, proof_hash, request_sha256,
                                                   message, now + CHALLENGE_SECONDS)
            return DeviceChallenge(challenge_id, message)

    def verify(self, challenge_id, peer, token, request_sha256, signature):
        if type(challenge_id) is not str or _HEX.fullmatch(challenge_id) is None:
            _deny()
        with self._lock:
            # Consume even a failed attempt; never let a challenge be reused.
            pending = self._pending.pop(challenge_id, None)
            if pending is None or self._clock() >= pending.deadline:
                _deny()
            token = validate_token(token)
            device, principal = self._check(pending.device.device_id, peer, token)
            if (device != pending.device or sha256(token.encode("ascii")).hexdigest() != pending.proof_hash
                    or _request(request_sha256) != pending.request_hash
                    or type(signature) is not bytes or not 8 <= len(signature) <= 80):
                _deny()
            try:
                _key(device.public_key_der).verify(signature, pending.message, ec.ECDSA(hashes.SHA256()))
            except (InvalidSignature, ValueError):
                _deny()
            return principal

    def revoke(self, device_id):
        """Local test inventory removal; no network operation or key material."""
        with self._lock:
            self._devices.pop(device_id, None)
            self._pending = {k: v for k, v in self._pending.items() if v.device.device_id != device_id}
