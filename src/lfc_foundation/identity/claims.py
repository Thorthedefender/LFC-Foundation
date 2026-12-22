"""Strict introspected access-proof profile and issuer+subject mapping."""
from __future__ import annotations
from dataclasses import dataclass, field
import re
from time import time
from urllib.parse import urlsplit
from typing import Protocol
from .errors import IdentityError
from ..values import MAX_MINOR, ValueContractError, parse_id

_REALMS={"staff","attendee","service"}
_SCOPE=re.compile(r"[a-z][a-z0-9_.:-]{0,79}")


def _safe_text(value,limit=256):
    return (type(value) is str and 0<len(value)<=limit and value.isascii()
            and all(32<ord(x)<127 for x in value))


def validate_https_uri(value):
    if not _safe_text(value,2048):
        raise IdentityError("TRUST_CONFIG","Invalid trusted HTTPS URI.")
    try:
        p=urlsplit(value)
        _=p.port
    except ValueError as exc:
        raise IdentityError("TRUST_CONFIG","Invalid trusted HTTPS URI.") from exc
    if (p.scheme!="https" or not p.hostname or p.username is not None or p.password is not None
        or p.query or p.fragment or "\\" in value):
        raise IdentityError("TRUST_CONFIG","Expected HTTPS URI without credentials, query or fragment.")
    return p


def validate_token(token):
    if not _safe_text(token,4096):
        raise IdentityError("TOKEN_INVALID","Missing or malformed access credential.")
    return token


@dataclass(frozen=True)
class TrustPolicy:
    issuer:str
    audience:str
    realm:str
    staff_acr:str|None=None
    max_access_seconds:int=600
    staff_auth_max_age:int=28800
    clock_skew_seconds:int=0

    def __post_init__(self):
        validate_https_uri(self.issuer)
        if not _safe_text(self.audience) or type(self.realm) is not str or self.realm not in _REALMS:
            raise IdentityError("TRUST_CONFIG","Invalid audience or account realm.")
        if self.realm=="staff" and not _safe_text(self.staff_acr):
            raise IdentityError("TRUST_CONFIG","Staff assurance marker must be configured for trusted issuer.")
        if self.realm!="staff" and self.staff_acr is not None:
            raise IdentityError("TRUST_CONFIG","Staff assurance marker requires staff realm.")
        for v,lo,hi in ((self.max_access_seconds,1,1800),(self.staff_auth_max_age,1,86400),(self.clock_skew_seconds,0,60)):
            if type(v) is not int or not lo<=v<=hi:
                raise IdentityError("TRUST_CONFIG","Invalid lifetime/skew configuration.")


@dataclass(frozen=True)
class SubjectBinding:
    actor_id:str=field(repr=False)
    realm:str
    active:bool

    def __post_init__(self):
        try:parse_id(self.actor_id)
        except ValueContractError as exc:raise IdentityError("SUBJECT_BINDING","Invalid bound actor identifier.") from exc
        if type(self.realm) is not str or self.realm not in _REALMS or type(self.active) is not bool:
            raise IdentityError("SUBJECT_BINDING","Invalid subject binding.")


@dataclass(frozen=True)
class Principal:
    actor_id:str=field(repr=False)
    issuer:str=field(repr=False)
    subject:str=field(repr=False)
    audience:str
    realm:str
    issued_at:int
    expires_at:int
    scopes:tuple[str,...]
    staff_assured:bool


class Introspector(Protocol):
    def inspect(self,token:str)->dict: ...


class SubjectDirectory(Protocol):
    def resolve(self,issuer:str,subject:str)->SubjectBinding|None: ...


def _epoch(value):
    return type(value) is int and 0<=value<=MAX_MINOR


def _scopes(value):
    if type(value) is not str or len(value)>4096:
        raise IdentityError("CLAIMS_INVALID","Invalid access scope.")
    parts=value.split(" ") if value else []
    if len(parts)>64 or any(_SCOPE.fullmatch(x) is None for x in parts) or len(set(parts))!=len(parts):
        raise IdentityError("CLAIMS_INVALID","Invalid access scope.")
    return tuple(sorted(parts))


def validate_claims(policy:TrustPolicy,data,now:int):
    if type(data) is not dict or data.get("active") is not True:
        raise IdentityError("TOKEN_INACTIVE","Access proof not active.")
    if type(data.get("iss")) is not str or data.get("iss")!=policy.issuer or type(data.get("token_type")) is not str or data.get("token_type")!="Bearer":
        raise IdentityError("TRUST_MISMATCH","Issuer or token type is not trusted.")
    raw_aud=data.get("aud")
    aud=[raw_aud] if type(raw_aud) is str else raw_aud
    if type(aud) is not list or not 1<=len(aud)<=16 or not all(_safe_text(x) for x in aud) or len(set(aud))!=len(aud) or policy.audience not in aud:
        raise IdentityError("TRUST_MISMATCH","Access proof is not intended for this audience.")
    subject=data.get("sub")
    exp,iat,nbf=data.get("exp"),data.get("iat"),data.get("nbf",data.get("iat"))
    if not _safe_text(subject) or not all(_epoch(x) for x in (now,exp,iat,nbf)):
        raise IdentityError("CLAIMS_INVALID","Required access claims missing or invalid.")
    if exp<=now or iat>now+policy.clock_skew_seconds or nbf>now+policy.clock_skew_seconds or not iat<exp or nbf>=exp or exp-iat>policy.max_access_seconds:
        raise IdentityError("TOKEN_EXPIRED","Access proof expired, premature or lifetime exceeds policy.")
    staff_assured=False
    if policy.realm=="staff":
        auth_time=data.get("auth_time")
        if (data.get("acr")!=policy.staff_acr or not _epoch(auth_time) or
            auth_time>now+policy.clock_skew_seconds or auth_time>iat+policy.clock_skew_seconds or now-auth_time>policy.staff_auth_max_age):
            raise IdentityError("STAFF_ASSURANCE","Required staff assurance unavailable or stale.")
        staff_assured=True
    return subject,iat,exp,_scopes(data.get("scope","")),staff_assured


class IdentityValidator:
    """Introspect every access; map through separate trusted directory; no role grants."""
    def __init__(self,policy:TrustPolicy,introspector:Introspector,directory:SubjectDirectory,*,clock=time):
        if type(policy) is not TrustPolicy or not callable(getattr(introspector,"inspect",None)) or not callable(getattr(directory,"resolve",None)):
            raise IdentityError("TRUST_CONFIG","Trusted policy, introspector and subject directory required.")
        self.policy=policy
        self.introspector=introspector
        self.directory=directory
        self.clock=clock

    def authenticate(self,token:str)->Principal:
        token=validate_token(token)
        try:
            claims=self.introspector.inspect(token)
            now=int(self.clock())
        except IdentityError:
            raise
        except Exception as exc:
            raise IdentityError("IDENTITY_UNAVAILABLE","Could not verify access proof.") from exc
        subject,iat,exp,scopes,assured=validate_claims(self.policy,claims,now)
        try:
            binding=self.directory.resolve(self.policy.issuer,subject)
        except Exception as exc:
            raise IdentityError("IDENTITY_UNAVAILABLE","Subject binding unavailable.") from exc
        if type(binding) is not SubjectBinding or not binding.active or binding.realm!=self.policy.realm:
            raise IdentityError("SUBJECT_DENIED","No active matching subject binding.")
        return Principal(binding.actor_id,self.policy.issuer,subject,self.policy.audience,
                         binding.realm,iat,exp,scopes,assured)
