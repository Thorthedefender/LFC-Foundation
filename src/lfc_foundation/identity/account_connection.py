"""Account connection policy for the next connector; not a password or token issuer."""
from .claims import IdentityValidator, TrustPolicy
from .errors import IdentityError
from .owner import OWNER_AUDIENCES

ACCOUNT_ACCESS_SECONDS = 1600


def account_trust(issuer: str, audience: str, realm: str, *, staff_acr=None) -> TrustPolicy:
    if (realm not in ("attendee", "staff") or not isinstance(audience, str) or
            audience in OWNER_AUDIENCES):
        raise IdentityError("ACCOUNT_REALM", "Separate attendee or staff account realm required.")
    return TrustPolicy(issuer, audience, realm, staff_acr=staff_acr,
                       max_access_seconds=ACCOUNT_ACCESS_SECONDS)


class _ExactAudience:
    def __init__(self, introspector, audience):
        self.introspector, self.audience = introspector, audience

    def inspect(self, token):
        claims = self.introspector.inspect(token)
        if type(claims) is not dict:
            return {"active": False}
        audience = claims.get("aud")
        if audience != self.audience and audience != [self.audience]:
            return {"active": False}
        return claims


def account_validator(policy, introspector, directory, *, clock=None):
    """Every request introspects the owning issuer and resolves its active account.
    Service/owner realms and multi-audience access proofs are not accepted here.
    """
    if (type(policy) is not TrustPolicy or policy.realm not in ("staff", "attendee") or
            policy.max_access_seconds != ACCOUNT_ACCESS_SECONDS or policy.audience in OWNER_AUDIENCES or
            not callable(getattr(introspector, "inspect", None))):
        raise IdentityError("ACCOUNT_TRUST", "Exact account connection policy required.")
    kwargs = {} if clock is None else {"clock": clock}
    return IdentityValidator(policy, _ExactAudience(introspector, policy.audience),
                             directory, **kwargs)
