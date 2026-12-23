"""One-use test pairing to an already-bound account, not a credential issuer."""
from dataclasses import dataclass, field
from hashlib import sha256
from threading import Lock
from time import time, monotonic
import secrets

from ..config import Config, validate_config
from ..identity import ACCOUNT_ACCESS_SECONDS, SyntheticAuthority, SubjectBinding, account_trust, account_validator
from ..identity.claims import _scopes
from ..identity.errors import IdentityError
from ..values import parse_id
from .manual_pairing import ManualPairing, is_manual_code

PAIR_SECONDS = 120


def _deny():
    raise IdentityError("CONNECT_DENIED", "Account connection proof denied.")


def _digest(value):
    if type(value) is not str or len(value) != 43 or not value.isascii() or not all(
            c.isalnum() or c in "-_" for c in value):
        _deny()
    return sha256(value.encode("ascii")).digest()


@dataclass(frozen=True)
class PairCode:
    client: str
    code: str = field(repr=False)


@dataclass(frozen=True)
class AccessSession:
    token: str = field(repr=False)
    actor_id: str = field(repr=False)
    realm: str
    audience: str
    expires_at: int


@dataclass(frozen=True)
class _Pending:
    subject: str
    scopes: str
    actor_id: str
    deadline: float


class AccountPairing:
    """Test-only local operator issues a credential for one existing account.
    Requesters never choose subject/scopes. No public enrollment or passwords.
    """
    def __init__(self, config, client, issuer, audience, realm, directory, *,
                 staff_acr=None, clock=time, timer=monotonic, capacity=128):
        if (type(config) is not Config or config.profile != "test" or
                type(client) is not str or not client.isascii() or not 1 <= len(client) <= 64 or
                not all(c.islower() or c.isdigit() or c == "-" for c in client) or
                type(capacity) is not int or not 1 <= capacity <= 128):
            _deny()
        validate_config({"schema_version": config.schema_version, "profile": config.profile,
                         "log_level": config.log_level})
        self.client = client
        self.policy = account_trust(issuer, audience, realm, staff_acr=staff_acr)
        self._issuer = SyntheticAuthority(config, self.policy, clock=clock, capacity=capacity)
        self._validator = account_validator(self.policy, self._issuer, directory, clock=clock)
        self._directory, self._timer, self._capacity = directory, timer, capacity
        self._pending, self._sessions = {}, {}
        self._manual = ManualPairing(client)
        self._lock = Lock()

    @property
    def manual_pairing_supported(self):
        return self._manual.supported

    @property
    def qr_pairing_supported(self):
        return self._manual.supported

    def create_local_code(self, subject, scopes="", *, manual=False, replace=False):
        if (type(manual) is not bool or type(replace) is not bool or
                (manual and not self.manual_pairing_supported) or (replace and not self.qr_pairing_supported)):
            _deny()
        parse_id(subject)
        _scopes(scopes)
        binding = self._directory.resolve(self.policy.issuer, subject)
        if type(binding) is not SubjectBinding or not binding.active or binding.realm != self.policy.realm:
            _deny()
        with self._lock:
            now = self._timer()
            self._pending = {k: v for k, v in self._pending.items() if v.deadline > now}
            pending = _Pending(subject, scopes, binding.actor_id, now + PAIR_SECONDS)
            if manual:
                # Explicit manual pairing replaces other pending challenges on
                # this lane. A short code cannot create a second parallel grant.
                self._pending.clear()
                return PairCode(self.client, self._manual.issue(pending, now, PAIR_SECONDS))
            self._manual.invalidate()
            if replace:
                self._pending.clear()
            if len(self._pending) >= self._capacity:
                _deny()
            code = secrets.token_urlsafe(32)
            digest = _digest(code)
            if digest in self._pending:
                _deny()
            self._pending[digest] = pending
            return PairCode(self.client, code)

    def exchange(self, code):
        with self._lock:
            now = self._timer()
            pending = (self._manual.consume(code, now) if is_manual_code(code)
                       else self._pending.pop(_digest(code), None))
            if pending is None or pending.deadline <= now:
                _deny()
            binding = self._directory.resolve(self.policy.issuer, pending.subject)
            if (type(binding) is not SubjectBinding or not binding.active or binding.realm != self.policy.realm
                    or binding.actor_id != pending.actor_id):
                _deny()
            pair = self._issuer.issue(pending.subject, pending.scopes)
            principal = self._validator.authenticate(pair.access)
            if principal.actor_id != pending.actor_id:
                self._issuer.revoke(pair.family_id)
                _deny()
            self._sessions[_digest(pair.access)] = (pair.family_id, principal.actor_id,
                                                   self._timer() + ACCOUNT_ACCESS_SECONDS)
            return AccessSession(pair.access, principal.actor_id, principal.realm,
                                 principal.audience, principal.expires_at)

    def authenticate(self, token):
        # Always revalidate the current owning account binding and exact audience.
        with self._lock:
            active = self._sessions.get(_digest(token))
            if active is None:
                _deny()
            try:
                if self._timer() >= active[2]:
                    _deny()
                principal = self._validator.authenticate(token)
                if principal.actor_id != active[1]:
                    _deny()
                return principal
            except IdentityError:
                self._issuer.revoke(active[0])
                self._sessions.pop(_digest(token), None)
                raise

    def logout(self, token):
        with self._lock:
            key = _digest(token)
            active = self._sessions.get(key)
            if active is None:
                _deny()
            self._issuer.revoke(active[0])
            del self._sessions[key]
