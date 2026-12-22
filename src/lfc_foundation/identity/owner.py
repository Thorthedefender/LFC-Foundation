"""Isolated native owner evidence; never a generic staff Principal or permission grant."""
from dataclasses import dataclass, field
from hashlib import sha256
import secrets
from threading import Lock
from time import time

from .claims import validate_https_uri, validate_token, _safe_text, _epoch, _scopes
from .errors import IdentityError
from ..values import parse_id
from ..config import Config, validate_config

OWNER_AUDIENCES = frozenset({"lfc-owner-windows-api", "lfc-owner-android-api"})


@dataclass(frozen=True)
class OwnerTrust:
    issuer: str
    audience: str
    mfa_acr: str
    access_seconds: int = 300
    assurance_seconds: int = 300

    def __post_init__(self):
        validate_https_uri(self.issuer)
        if (type(self.audience) is not str or self.audience not in OWNER_AUDIENCES or
                not _safe_text(self.mfa_acr) or type(self.access_seconds) is not int or
                not 1 <= self.access_seconds <= 600 or type(self.assurance_seconds) is not int or
                not 1 <= self.assurance_seconds <= 600):
            raise IdentityError("OWNER_TRUST_CONFIG", "Invalid dedicated owner trust.")


@dataclass(frozen=True)
class OwnerBinding:
    actor_id: str = field(repr=False)
    active: bool

    def __post_init__(self):
        try:
            parse_id(self.actor_id)
        except ValueError as exc:
            raise IdentityError("OWNER_BINDING", "Invalid explicit owner binding.") from exc
        if type(self.active) is not bool:
            raise IdentityError("OWNER_BINDING", "Invalid owner binding state.")


@dataclass(frozen=True)
class OwnerPrincipal:
    actor_id: str = field(repr=False)
    issuer: str = field(repr=False)
    subject: str = field(repr=False)
    audience: str
    issued_at: int
    expires_at: int
    auth_time: int
    scopes: tuple[str, ...]

    def step_up_fresh(self, now, maximum_age):
        return (_epoch(now) and type(maximum_age) is int and 1 <= maximum_age <= 300 and
                self.issued_at <= now < self.expires_at and 0 <= now-self.auth_time <= maximum_age)


class OwnerIdentityValidator:
    """Explicit trusted issuer + exclusive native audience + MFA + explicit owner directory."""

    def __init__(self, trust, introspector, directory, *, clock=time):
        if (type(trust) is not OwnerTrust or not callable(getattr(introspector, "inspect", None)) or
                not callable(getattr(directory, "resolve", None))):
            raise IdentityError("OWNER_TRUST_CONFIG", "Owner trust and directory required.")
        self.trust, self.introspector, self.directory, self.clock = trust, introspector, directory, clock

    def authenticate(self, token):
        token = validate_token(token)
        try:
            claims = self.introspector.inspect(token)
            now = int(self.clock())
        except Exception as exc:
            raise IdentityError("OWNER_IDENTITY_UNAVAILABLE", "Owner proof unavailable.") from exc
        if type(claims) is not dict or claims.get("active") is not True:
            raise IdentityError("OWNER_DENIED", "Owner proof not active.")
        raw = claims.get("aud")
        audiences = [raw] if type(raw) is str else raw
        if (claims.get("iss") != self.trust.issuer or claims.get("token_type") != "Bearer" or
                claims.get("lfc_realm") != "owner" or type(audiences) is not list or audiences != [self.trust.audience]):
            raise IdentityError("OWNER_DENIED", "Wrong owner proof audience or realm.")
        subject = claims.get("sub")
        iat, exp, nbf, auth = (claims.get("iat"), claims.get("exp"), claims.get("nbf", claims.get("iat")), claims.get("auth_time"))
        if (not _safe_text(subject) or not all(_epoch(x) for x in (now, iat, exp, nbf, auth)) or
                not auth <= iat <= now < exp or nbf > now or nbf >= exp or exp-iat > self.trust.access_seconds or
                claims.get("acr") != self.trust.mfa_acr or now-auth > self.trust.assurance_seconds):
            raise IdentityError("OWNER_DENIED", "Fresh owner MFA and access proof required.")
        scopes = _scopes(claims.get("scope", ""))
        try:
            binding = self.directory.resolve(self.trust.issuer, subject)
        except Exception as exc:
            raise IdentityError("OWNER_IDENTITY_UNAVAILABLE", "Owner binding unavailable.") from exc
        if type(binding) is not OwnerBinding or not binding.active:
            raise IdentityError("OWNER_DENIED", "Explicit active owner binding required.")
        return OwnerPrincipal(binding.actor_id, self.trust.issuer, subject, self.trust.audience, iat, exp, auth, scopes)


class OwnerTestIssuer:
    """Synthetic, short-lived opaque proofs only. No real enrollment, password or session service."""

    def __init__(self, config, trust, *, clock=time, capacity=128):
        if (type(config) is not Config or config.profile != "test" or type(trust) is not OwnerTrust or
                type(capacity) is not int or not 1 <= capacity <= 1024):
            raise IdentityError("OWNER_TEST_REQUIRED", "Explicit isolated test issuer required.")
        validate_config({"schema_version": config.schema_version, "profile": config.profile, "log_level": config.log_level})
        self.trust, self.clock, self.capacity = trust, clock, capacity
        self._claims = {}
        self._lock = Lock()

    @staticmethod
    def _digest(token):
        return sha256(validate_token(token).encode("ascii")).digest()

    def issue(self, subject, scopes):
        parse_id(subject)
        _scopes(scopes)
        now = int(self.clock())
        token = secrets.token_urlsafe(32)
        digest = self._digest(token)
        with self._lock:
            self._claims = {k: v for k, v in self._claims.items() if v["exp"] > now}
            if len(self._claims) >= self.capacity or digest in self._claims:
                raise IdentityError("OWNER_TEST_CAPACITY", "Test issuer capacity reached.")
            self._claims[digest] = {"active": True, "iss": self.trust.issuer, "aud": self.trust.audience,
                "sub": subject, "token_type": "Bearer", "lfc_realm": "owner", "iat": now,
                "exp": now+self.trust.access_seconds, "auth_time": now, "acr": self.trust.mfa_acr, "scope": scopes}
        return token

    def inspect(self, token):
        with self._lock:
            claim = self._claims.get(self._digest(token))
            return dict(claim) if claim and claim["exp"] > int(self.clock()) else {"active": False}

    def revoke(self, token):
        with self._lock:
            self._claims.pop(self._digest(token), None)
