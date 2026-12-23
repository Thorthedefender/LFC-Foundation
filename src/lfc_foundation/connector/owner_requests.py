"""Exact typed owner request proof before the owning provider is called.

The verified transport (not an untrusted caller-supplied HTTP header) supplies
the peer IPv6. This adapter computes the digest of the exact incoming route and
raw body. It is not a public listener, account issuer or authorization bypass.
"""
from dataclasses import dataclass, field
from hashlib import sha256
import re

from ..values import decode_canonical, ValueContractError
from ..identity.errors import IdentityError
from ..identity.owner import OwnerPrincipal
from ..identity.owner_device import OwnerDeviceGate

_ID = r"[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}"
_ROUTE = re.compile(rf"/owner/v1/(windows|android)/orgs/({_ID})/events/({_ID})/devices/({_ID})/([a-z-]+)")
_COMMANDS = frozenset("""enroll session-open session-status step-up session-close revoke
targets-list target-status server-preview server-approve server-execute server-diagnostics
server-config-preview app-status app-preview app-approve app-execute db-status db-preview
db-approve db-execute summary-status update-status
device-admin-list device-admin-preview device-admin-approve device-admin-execute promotion-list promotion-preview promotion-approve promotion-execute
bench-check-review bench-check-queue""".split())
MAX_OWNER_BODY = 8192


def _deny():
    raise IdentityError("OWNER_REQUEST_DENIED", "Exact owner device request denied.")


@dataclass(frozen=True)
class OwnerRequest:
    path: str = field(repr=False)
    body: bytes = field(repr=False)

    def __post_init__(self):
        if type(self.path) is not str or len(self.path)>512 or type(self.body) is not bytes or not 1<=len(self.body)<=MAX_OWNER_BODY:
            _deny()
        match = _ROUTE.fullmatch(self.path)
        if not match or match.group(5) not in _COMMANDS:
            _deny()
        try:
            if type(decode_canonical(self.body)) is not dict:
                _deny()
        except ValueContractError:
            _deny()

    @property
    def client(self):
        return _ROUTE.fullmatch(self.path).group(1)

    @property
    def device(self):
        return _ROUTE.fullmatch(self.path).group(4)

    @property
    def digest(self):
        data = (b"LFC-OWNER-REQUEST-V1\nPOST\n" + self.path.encode("ascii") + b"\n" +
                sha256(self.body).hexdigest().encode("ascii"))
        return sha256(data).hexdigest()


@dataclass(frozen=True)
class AuthorizedOwnerRequest:
    principal: OwnerPrincipal = field(repr=False)
    request: OwnerRequest = field(repr=False)


class OwnerRequestProof:
    """Bind an independently configured per-platform gate to exact request bytes.
    The owning provider must separately enforce scope, session, policy, MFA
    freshness, preview/approval, idempotency and audit as before.
    """
    def __init__(self, gates):
        if (type(gates) is not dict or set(gates)!={"windows","android"} or
                any(type(gate) is not OwnerDeviceGate or gate.audience!=f"lfc-owner-{client}-api"
                    for client,gate in gates.items())):
            _deny()
        self._gates = dict(gates)

    def challenge(self, observed_peer, token, path, raw_body):
        request = OwnerRequest(path,raw_body)
        return self._gates[request.client].start(request.device, observed_peer, token, request.digest)

    def authorize(self, observed_peer, token, path, raw_body, challenge_id, signature):
        request = OwnerRequest(path,raw_body)
        principal = self._gates[request.client].verify(challenge_id,observed_peer,token,request.digest,signature)
        if principal.audience != f"lfc-owner-{request.client}-api":
            _deny()
        return AuthorizedOwnerRequest(principal,request)
