"""Conservative provider-local authorization; no client-supplied role authority."""
from __future__ import annotations
from types import MappingProxyType
from ..identity import Principal
from ..identity.claims import validate_https_uri
from .model import Approval, Decision, Grant, Resource, RequestScope, canonical, epoch
from .vocabulary import VOCABULARY

_PROVIDERS={"LFC-Staff-System","LFC-Reg-System","LFC-Website"}
_REALMS={"staff","attendee","service"}
_MAX_GRANTS=512


class ProviderPolicy:
    def __init__(self,provider:str,audience:str,issuers:dict[str,str]):
        if (type(provider) is not str or provider not in _PROVIDERS or type(audience) is not str
            or not audience or len(audience)>256 or type(issuers) is not dict or not issuers or not set(issuers)<=_REALMS):
            raise ValueError("Invalid trusted provider policy.")
        try:
            for uri in issuers.values():validate_https_uri(uri)
        except Exception as exc:raise ValueError("Invalid trusted issuer.") from exc
        self.provider=provider
        self.audience=audience
        self.issuers=MappingProxyType(dict(issuers))

    def _principal_ok(self,principal,action,now):
        return (type(principal) is Principal and canonical(principal.actor_id)
                and type(principal.realm) is str and principal.realm in self.issuers
                and principal.issuer==self.issuers[principal.realm] and principal.audience==self.audience
                and epoch(principal.issued_at) and epoch(principal.expires_at)
                and principal.issued_at<=now<principal.expires_at
                and type(principal.scopes) is tuple and len(principal.scopes)<=64
                and all(type(x) is str for x in principal.scopes) and action in principal.scopes
                and (principal.realm!="staff" or principal.staff_assured is True))

    def _grants_ok(self,grants):
        return type(grants) is tuple and len(grants)<=_MAX_GRANTS and all(type(g) is Grant for g in grants)

    def _matching(self,grants,principal,action,resource,now):
        return [g for g in grants if g.matches(principal,action,resource,now)]

    def evaluate(self,action,scope,resource,principal=None,grants=(),*,now,
                 delegated_service=None,service_grants=(),approval=None):
        known=type(action) is str and action in VOCABULARY
        name=action if known else "unknown"
        def deny(code):return Decision(False,code,name)
        if not known:return deny("ACTION_UNKNOWN")
        spec=VOCABULARY[action]
        if (type(scope) is not RequestScope or type(resource) is not Resource or not epoch(now)
            or self.provider!=spec.provider or resource.provider!=self.provider or resource.kind!=spec.resource_type):
            return deny("RESOURCE_AUTHORITY")
        if (scope.organization_id,scope.event_id)!=(resource.organization_id,resource.event_id):
            return deny("SCOPE_MISMATCH")
        if spec.public:
            return Decision(True,"PUBLIC_PROJECTION",name) if resource.published is True else deny("NOT_PUBLISHED")
        if not self._principal_ok(principal,action,now) or principal.realm not in spec.realms:
            return deny("PRINCIPAL_DENIED")
        if not self._grants_ok(grants) or not self._grants_ok(service_grants):
            return deny("POLICY_UNAVAILABLE")
        matching=self._matching(grants,principal,action,resource,now)
        if any(g.effect=="deny" for g in matching):
            return deny("EXPLICIT_DENY")
        if spec.self_owned:
            if resource.owner_actor_id!=principal.actor_id:
                return deny("OWNER_MISMATCH")
        elif not any(g.effect=="allow" for g in matching):
            return deny("NO_SCOPED_GRANT")
        if delegated_service is not None:
            if (not self._principal_ok(delegated_service,action,now) or delegated_service.realm!="service"
                or delegated_service.actor_id==principal.actor_id):
                return deny("DELEGATION_DENIED")
            service_matches=self._matching(service_grants,delegated_service,action,resource,now)
            if any(g.effect=="deny" for g in service_matches) or not any(g.effect=="allow" for g in service_matches):
                return deny("DELEGATION_DENIED")
        elif service_grants:
            return deny("DELEGATION_DENIED")
        if spec.approval_required:
            if type(approval) is not Approval or not approval.matches(principal,action,resource,now):
                return deny("APPROVAL_REQUIRED")
            return Decision(False,"APPROVAL_CONSUMPTION_REQUIRED",name,require_approval_consume=True)
        return Decision(True,"AUTHORIZED",name)
