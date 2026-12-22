"""Synthetic-only in-memory identity fixture with rotation/revocation.
Not a production credential issuer, login service, or permission authority.
"""
from dataclasses import dataclass,field,asdict
from hashlib import sha256
import secrets
from threading import Lock
from time import time
from .claims import TrustPolicy, validate_token
from .errors import IdentityError
from ..values import new_id, parse_id
from ..config import Config, ConfigError, validate_config


@dataclass(frozen=True)
class TokenPair:
    access:str=field(repr=False)
    refresh:str=field(repr=False)
    family_id:str=field(repr=False)


class SyntheticAuthority:
    def __init__(self,config:Config,policy:TrustPolicy,*,clock=time,capacity=128):
        if (type(config) is not Config or config.profile!="test" or type(policy) is not TrustPolicy
            or type(capacity) is not int or not 1<=capacity<=1024):
            raise IdentityError("SYNTHETIC_ONLY","Synthetic authority requires explicit test profile.")
        try:
            validate_config(asdict(config))
        except ConfigError as exc:
            raise IdentityError('SYNTHETIC_ONLY','Invalid test configuration.') from exc
        self._policy=policy
        self._clock=clock
        self._capacity=capacity
        self._access={}
        self._refresh={}
        self._revoked=set()
        self._lock=Lock()

    def _allocate(self,entries):
        token=secrets.token_urlsafe(32)
        digest=sha256(token.encode("ascii")).digest()
        if digest in entries or len(entries)>=self._capacity:
            raise IdentityError("SYNTHETIC_CAPACITY","Synthetic credential capacity reached.")
        return token,digest

    def _new_pair(self,subject,scopes,family,auth_time,refresh_expires):
        now=int(self._clock())
        access,aid=self._allocate(self._access)
        refresh,rid=self._allocate(self._refresh)
        claims={"active":True,"iss":self._policy.issuer,"aud":self._policy.audience,
                "sub":subject,"token_type":"Bearer","iat":now,"exp":now+self._policy.max_access_seconds,
                "scope":scopes,"auth_time":auth_time}
        if self._policy.realm=="staff":
            claims["acr"]=self._policy.staff_acr
        self._access[aid]=(family,claims)
        self._refresh[rid]=(family,subject,scopes,auth_time,refresh_expires,False)
        return TokenPair(access,refresh,family)

    def issue(self,subject,scopes=""):
        # Fixture subjects are synthetic UUIDs rather than person identifiers.
        try:parse_id(subject)
        except ValueError as exc:raise IdentityError("SYNTHETIC_ONLY","Synthetic UUID subject required.") from exc
        if type(scopes) is not str or len(scopes)>4096:
            raise IdentityError("SYNTHETIC_ONLY","Invalid synthetic scope.")
        with self._lock:
            now=int(self._clock())
            return self._new_pair(subject,scopes,new_id(),now,now+3600)

    def inspect(self,token):
        token=validate_token(token)
        digest=sha256(token.encode("ascii")).digest()
        with self._lock:
            entry=self._access.get(digest)
            if entry is None or entry[0] in self._revoked or entry[1]["exp"]<=int(self._clock()):
                return {"active":False}
            return dict(entry[1])

    def refresh(self,token):
        token=validate_token(token)
        digest=sha256(token.encode("ascii")).digest()
        with self._lock:
            item=self._refresh.get(digest)
            if item is None:
                raise IdentityError("TOKEN_INACTIVE","Refresh fixture not active.")
            family,subject,scopes,auth_time,expires,used=item
            if used:
                self._revoked.add(family)
                raise IdentityError("REFRESH_REPLAY","Refresh fixture reused; family revoked.")
            if family in self._revoked or expires<=int(self._clock()):
                raise IdentityError("TOKEN_INACTIVE","Refresh fixture not active.")
            new=self._new_pair(subject,scopes,family,auth_time,expires)
            self._refresh[digest]=(family,subject,scopes,auth_time,expires,True)
            return new

    def revoke(self,family_id):
        with self._lock:
            if not any(family_id==entry[0] for entry in self._refresh.values()):
                raise IdentityError("TOKEN_INACTIVE","Synthetic family not present.")
            self._revoked.add(family_id)
