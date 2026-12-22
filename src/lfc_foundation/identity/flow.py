"""Bounded local login transaction/PKCE S256 helper; not a token exchanger."""
from dataclasses import dataclass, field, asdict
from hashlib import sha256
from base64 import urlsafe_b64encode
import secrets
from threading import Lock
from time import monotonic
from .claims import validate_https_uri, validate_token
from ..config import Config, ConfigError, validate_config
from .errors import IdentityError


def pkce_challenge(verifier):
    if (type(verifier) is not str or not 43<=len(verifier)<=128 or not verifier.isascii()
        or not all(c.isalnum() or c in "-._~" for c in verifier)):
        raise IdentityError("PKCE_INVALID","Invalid PKCE verifier.")
    return urlsafe_b64encode(sha256(verifier.encode("ascii")).digest()).rstrip(b"=").decode("ascii")


@dataclass(frozen=True)
class FlowStart:
    state:str=field(repr=False)
    challenge:str=field(repr=False)
    nonce:str=field(repr=False)
    redirect_uri:str
    issuer:str


@dataclass(frozen=True)
class FlowProof:
    verifier:str=field(repr=False)
    nonce:str=field(repr=False)
    issuer:str
    redirect_uri:str


class AuthorizationFlowStore:
    """Isolated per-client in-memory state, explicit test/local usage; one-use binding."""
    def __init__(self,config:Config,issuer,redirect_uri,*,ttl_seconds=300,capacity=128,clock=monotonic):
        try:
            if type(config) is not Config: raise ConfigError('Invalid profile.')
            validate_config(asdict(config))
        except ConfigError as exc:
            raise IdentityError('FLOW_CONFIG','Login transaction store requires valid local/test configuration.') from exc
        validate_https_uri(issuer)
        validate_https_uri(redirect_uri)
        if type(ttl_seconds) is not int or not 1<=ttl_seconds<=600 or type(capacity) is not int or not 1<=capacity<=1024:
            raise IdentityError("FLOW_CONFIG","Invalid login transaction limits.")
        self._issuer=issuer
        self._redirect=redirect_uri
        self._ttl=ttl_seconds
        self._capacity=capacity
        self._clock=clock
        self._entries={}
        self._lock=Lock()

    def _prune(self,now):
        for key,(expires,_proof) in list(self._entries.items()):
            if expires<=now:
                del self._entries[key]

    def begin(self):
        with self._lock:
            now=self._clock()
            self._prune(now)
            if len(self._entries)>=self._capacity:
                raise IdentityError("FLOW_CAPACITY","Too many pending login transactions.")
            state=secrets.token_urlsafe(32)
            nonce=secrets.token_urlsafe(32)
            verifier=secrets.token_urlsafe(32)
            key=sha256(state.encode("ascii")).digest()
            if key in self._entries:
                raise IdentityError("FLOW_CAPACITY","Could not allocate unique login transaction.")
            proof=FlowProof(verifier,nonce,self._issuer,self._redirect)
            self._entries[key]=(now+self._ttl,proof)
            return FlowStart(state,pkce_challenge(verifier),nonce,self._redirect,self._issuer)

    def consume(self,state,issuer,redirect_uri):
        state=validate_token(state)
        key=sha256(state.encode("ascii")).digest()
        with self._lock:
            now=self._clock()
            entry=self._entries.pop(key,None)  # one-time even if callback binding fails
            self._prune(now)
        if entry is None or entry[0]<=now:
            raise IdentityError("FLOW_INVALID","Login transaction expired, unknown or replayed.")
        proof=entry[1]
        if issuer!=proof.issuer or redirect_uri!=proof.redirect_uri:
            raise IdentityError("FLOW_BINDING","Login callback binding mismatch.")
        return proof  # use with vetted code exchange/ID-token nonce validation; no token minted here
