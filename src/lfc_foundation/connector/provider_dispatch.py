"""Test-only single-origin owning-provider dispatch, no arbitrary proxy.

Gateway account proof stays at connector. Only pre-approved current provider
identity proofs may travel to fixed loopback TLS providers, with exact actor,
realm, audience, lane and scope. Owning providers decide every operation.
"""
from dataclasses import dataclass,field
from http.client import HTTPSConnection,HTTPException
from types import MappingProxyType
import ssl
from time import time

from ..config import Config
from ..ecosystem.lan_routes import BenchLane
from ..ecosystem.lan_bridge import MAX_BODY
from ..identity import IdentityValidator
from ..identity.account_connection import _ExactAudience
from ..identity.errors import IdentityError
from ..security import SecretValue,TlsClientPolicy,SecurityError
from ..values import parse_id,decode_canonical,ValueContractError
from .accounts import AccountPairing

CLIENTS=MappingProxyType({
    "android-attendee":("attendee",frozenset({"android-attendee"}),"lfc-reg-android-api",None),
    "android-staff":("staff",frozenset({"android-staff","android-offline"}),"lfc-staff-android-api","lfc-reg-android-staff-api"),
    "windows-staff":("staff",frozenset({"windows-staff","windows-logistics","windows-offline"}),"lfc-staff-api","lfc-reg-api"),
})
PUBLIC=frozenset({"android-attendee","staff-public","website-public"})


def _deny():
    raise IdentityError("PROVIDER_DISPATCH_DENIED","Exact owning provider connection denied.")


@dataclass(frozen=True)
class ProviderTarget:
    lane:BenchLane
    port:int
    tls:TlsClientPolicy=field(repr=False)
    def __post_init__(self):
        if (type(self.lane) is not BenchLane or self.lane.lane.endswith("-owner") or
                type(self.port) is not int or not 1<=self.port<=65535 or
                type(self.tls) is not TlsClientPolicy or self.tls.minimum_version!="1.3" or self.tls.ca_file is None):
            _deny()


@dataclass(frozen=True)
class ProviderCredential:
    secret:SecretValue=field(repr=False)
    validator:IdentityValidator=field(repr=False)
    def __post_init__(self):
        if type(self.secret) is not SecretValue or type(self.validator) is not IdentityValidator:_deny()

    def verified(self,actor,realm,audience):
        try:
            token=self.secret.reveal_bytes().decode("ascii")
            validator=IdentityValidator(self.validator.policy,_ExactAudience(self.validator.introspector,audience),
                                        self.validator.directory,clock=self.validator.clock)
            principal=validator.authenticate(token)
            if (principal.actor_id,principal.realm,principal.audience)!=(actor,realm,audience):
                _deny()
            return token
        except (ValueError,UnicodeError,IdentityError):
            _deny()


@dataclass(frozen=True)
class AccountLink:
    client:str
    actor:str=field(repr=False)
    primary:ProviderCredential=field(repr=False)
    registration:ProviderCredential|None=field(default=None,repr=False)
    def __post_init__(self):
        parse_id(self.actor)
        if (type(self.client) is not str or self.client not in CLIENTS or type(self.primary) is not ProviderCredential or
                (self.registration is not None and type(self.registration) is not ProviderCredential)):
            _deny()
        realm,_,aud,reg=CLIENTS[self.client]
        if self.primary.validator.policy.realm!=realm or self.primary.validator.policy.audience!=aud:
            _deny()
        if reg is None and self.registration is not None:_deny()
        if self.registration is not None and (self.registration.validator.policy.realm!=realm or self.registration.validator.policy.audience!=reg):
            _deny()


@dataclass(frozen=True)
class ProviderReply:
    status:int
    content_type:str
    body:bytes=field(repr=False)


class AccountProviderDispatch:
    def __init__(self,config,accounts,targets,links,*,badge_public_key=None,fixture_clock=time):
        if (type(config) is not Config or config.profile!="test" or type(accounts) not in (list,tuple)
                or type(targets) not in (list,tuple) or type(links) not in (list,tuple)):
            _deny()
        if badge_public_key is not None and (type(badge_public_key) is not bytes or len(badge_public_key)!=32):_deny()
        if not callable(fixture_clock):_deny()
        self._badge=badge_public_key;self.fixture_clock=fixture_clock
        self.accounts={}
        self.targets={}
        self.links={}
        for account in accounts:
            if (type(account) is not AccountPairing or account.client not in CLIENTS or account.client in self.accounts
                    or account.policy.realm!=CLIENTS[account.client][0]):
                _deny()
            self.accounts[account.client]=account
        for target in targets:
            if type(target) is not ProviderTarget or target.lane.lane in self.targets:_deny()
            self.targets[target.lane.lane]=target
        if not self.accounts or not self.targets or len(self.targets)>8 or not 1<=len(links)<=128:_deny()
        # One exact shared event per isolated connector.
        if len({(x.lane.org,x.lane.event) for x in self.targets.values()})!=1:_deny()
        for link in links:
            if type(link) is not AccountLink or link.client not in self.accounts or (link.client,link.actor) in self.links:_deny()
            self.links[(link.client,link.actor)]=link
        self.accounts=MappingProxyType(self.accounts);self.targets=MappingProxyType(self.targets);self.links=MappingProxyType(self.links)

    def profile(self,client,token):
        account=self.accounts.get(client)
        if account is None:_deny()
        principal=account.authenticate(token)
        if (client,principal.actor_id) not in self.links:_deny()
        _,allowed,_,_=CLIENTS[client]
        lanes=sorted(name for name in self.targets if name in allowed or name in PUBLIC)
        if not any(name in allowed for name in lanes):_deny()
        any_target=next(iter(self.targets.values())).lane
        device=None
        for name in lanes:
            if name in allowed and name.endswith("-offline"):
                device=self.targets[name].lane.device
        return {"schema_version":1,"client":client,"org":any_target.org,"event":any_target.event,
                "device":device,"lanes":lanes,"badge_key":self._badge.hex() if self._badge else None,
                "fixture_epoch":int(self.fixture_clock()),"expires_at":principal.expires_at}

    def call(self,client,token,lane,method,path,body):
        if type(client) is not str or type(lane) is not str:_deny()
        target=self.targets.get(lane)
        if target is None:_deny()
        route=target.lane.route(method,path)
        if route is None:_deny()
        headers={"Accept":route.content_type,"Connection":"close"}
        if client=="public":
            if token is not None or lane not in PUBLIC or route.proof!="none":_deny()
        else:
            account=self.accounts.get(client)
            if account is None or type(token) is not str:_deny()
            principal=account.authenticate(token)
            realm,allowed,audience,reg_audience=CLIENTS[client]
            if principal.realm!=realm or (lane not in allowed and not(lane in PUBLIC and route.proof=="none")):_deny()
            if route.proof!="none":
                link=self.links.get((client,principal.actor_id))
                if link is None:_deny()
                headers["Authorization"]="Bearer "+link.primary.verified(principal.actor_id,realm,audience)
                # Only owning desk/finance/vendor verification and offline routes need Reg proof.
                needs_reg=route.proof=="paired" or (route.proof=="optional-paired" and path.rsplit("/",1)[-1] in ("desk","finance","vendor-verify"))
                if needs_reg:
                    if link.registration is None or reg_audience is None:_deny()
                    headers["X-LFC-Reg-Proof"]=link.registration.verified(principal.actor_id,realm,reg_audience)
        if method=="POST":
            if type(body) is not bytes or not 1<=len(body)<=MAX_BODY:_deny()
            try:
                if type(decode_canonical(body)) is not dict:_deny()
            except ValueContractError:_deny()
            headers["Content-Type"]="application/json"
        elif method!="GET" or body is not None:_deny()
        try:
            conn=HTTPSConnection("127.0.0.1",target.port,context=target.tls.context(),timeout=4)
        except (SecurityError,OSError,ValueError):
            return ProviderReply(502,"application/json",b'{"code":"PROVIDER_UNAVAILABLE"}')
        try:
            conn.request(method,path,body=body,headers=headers)
            reply=conn.getresponse()
            length=reply.headers.get_all("Content-Length",[])
            types=reply.headers.get_all("Content-Type",[])
            expected=route.content_type if reply.status==200 else "application/json"
            if (not (200<=reply.status<300 or 400<=reply.status<=599) or len(length)!=1 or not length[0].isdigit()
                    or len(length[0])>8 or int(length[0])>route.response_limit or types!=[expected]
                    or any(reply.headers.get(h) is not None for h in ("Transfer-Encoding","Content-Encoding","Set-Cookie","Location"))):
                raise ValueError("Owning response unavailable.")
            data=reply.read(route.response_limit+1)
            if len(data)!=int(length[0]) or len(data)>route.response_limit:raise ValueError("Owning response unavailable.")
            return ProviderReply(reply.status,expected,data)
        except (HTTPException,OSError,ValueError,ssl.SSLError):
            return ProviderReply(502,"application/json",b'{"code":"PROVIDER_UNAVAILABLE"}')
        finally:conn.close()
