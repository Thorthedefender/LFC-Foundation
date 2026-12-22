"""Exclusive service-realm read-only owner-summary authority, no delegated human token."""
from types import MappingProxyType
from time import time
from ..config import Config
from ..identity import IdentityValidator,TrustPolicy,IdentityError
from ..identity.claims import validate_token
from .model import Grant,Resource,RequestScope
from .policy import ProviderPolicy

SUMMARY_LANES=MappingProxyType({
    "LFC-Staff-System":("lfc-staff-owner-summary-api","staff.owner-summary.read"),
    "LFC-Reg-System":("lfc-reg-owner-summary-api","reg.owner-summary.read"),
})


class _Snapshot:
    def __init__(self,claims):self.claims=claims
    def inspect(self,_token):return self.claims


class OwnerSummaryAuthority:
    """Provider-local exact audience, explicit service directory/grants and scope; test-only."""
    def __init__(self,config,provider,trust,introspector,directory,grants,*,clock=time):
        if type(config) is not Config or config.profile!="test" or provider not in SUMMARY_LANES or type(trust) is not TrustPolicy:
            raise ValueError("Explicit test summary authority required")
        audience,action=SUMMARY_LANES[provider]
        if (trust.realm!="service" or trust.audience!=audience or type(grants) is not tuple or len(grants)>512 or
                any(type(g) is not Grant or g.realm!="service" or g.action!=action for g in grants) or
                not callable(getattr(introspector,"inspect",None)) or not callable(getattr(directory,"resolve",None))):
            raise ValueError("Summary proof/grant mismatch")
        self.provider,self.action,self.trust=provider,action,trust
        self.introspector,self.directory,self.grants,self.clock=introspector,directory,grants,clock
        self.policy=ProviderPolicy(provider,audience,{"service":trust.issuer})

    def require(self,token,org,event):
        try:
            claims=self.introspector.inspect(validate_token(token))
            if type(claims) is not dict or claims.get("aud") not in (self.trust.audience,[self.trust.audience]):
                raise IdentityError("TRUST_MISMATCH","Exclusive summary audience required.")
            p=IdentityValidator(self.trust,_Snapshot(claims),self.directory,clock=self.clock).authenticate(token)
            if not self.policy.evaluate(self.action,RequestScope(org,event),Resource(self.provider,"owner-summary",org,event,event),p,self.grants,now=int(self.clock())).allowed:
                raise IdentityError("TRUST_MISMATCH","Scoped summary grant denied.")
            return p
        except IdentityError:raise
        except Exception as exc:raise IdentityError("TRUST_MISMATCH","Summary evidence unavailable.") from exc
