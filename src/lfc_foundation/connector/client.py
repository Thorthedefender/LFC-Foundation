"""Fixed-origin native-style reference client. In-memory test access proof only."""
from dataclasses import dataclass, field
from time import time
import json

from ..communication import HttpTransport, Request, CommunicationError, TransportError
from ..communication.json_body import decode_body
from ..identity import ACCOUNT_ACCESS_SECONDS
from ..identity.errors import IdentityError
from ..identity.owner import OWNER_AUDIENCES
from ..security import TlsClientPolicy
from ..values import parse_id
from .accounts import _digest
from .manual_pairing import is_manual_code


@dataclass(frozen=True)
class SessionView:
    actor_id: str = field(repr=False)
    realm: str
    audience: str
    expires_at: int


class ConnectionClient:
    """Single trusted HTTPS origin + one local synthetic pairing code.
    Never stores a token on disk or follows redirects; no implicit retries.
    """
    def __init__(self, origin, client, realm, audience, *, tls_policy=None, clock=time):
        if (type(origin) is not str or not origin.startswith("https://") or
                type(client) is not str or not client.isascii() or not 1 <= len(client) <= 64
                or not all(c.islower() or c.isdigit() or c=="-" for c in client) or
                realm not in ("attendee", "staff") or type(audience) is not str
                or audience in OWNER_AUDIENCES or not 1<=len(audience)<=256
                or (tls_policy is not None and (type(tls_policy) is not TlsClientPolicy or
                                               tls_policy.minimum_version != "1.3"))):
            raise IdentityError("CONNECTION_CONFIG", "Exact HTTPS account client configuration required.")
        self._transport = HttpTransport(origin, tls_policy=tls_policy)
        self._prefix = "/connection/v1/" + client + "/"
        self._realm, self._audience, self._clock = realm, audience, clock
        self._token, self._session = None, None

    def _call(self, verb, route, data=None, token=None):
        headers = {"Accept": "application/json"}
        payload = None
        if token is not None:
            headers["Authorization"] = "Bearer " + token
        if data is not None:
            headers["Content-Type"] = "application/json"
            payload = json.dumps(data,separators=(",",":"),ensure_ascii=True).encode("ascii")
        try:
            response = self._transport.send(Request(verb,self._prefix+route,headers,payload), 5)
            if response.status!=200 or response.headers.get("content-type")!="application/json":
                raise IdentityError("CONNECTION_DENIED", "Account connection request denied.")
            return decode_body(response.body)
        except (TransportError, CommunicationError) as exc:
            raise IdentityError("CONNECTION_UNAVAILABLE", "Verified connection failed; no automatic retry.") from exc

    def _view(self, payload):
        if (type(payload) is not dict or set(payload)!={"actor_id","realm","audience","expires_at"}
                or payload["realm"]!=self._realm or payload["audience"]!=self._audience
                or type(payload["expires_at"]) is not int
                or not int(self._clock()) < payload["expires_at"] <= int(self._clock())+ACCOUNT_ACCESS_SECONDS):
            raise IdentityError("CONNECTION_DENIED", "Unexpected account session metadata.")
        try:
            parse_id(payload["actor_id"])
        except ValueError as exc:
            raise IdentityError("CONNECTION_DENIED", "Unexpected account identity.") from exc
        return SessionView(**payload)

    def pair(self, code):
        if self._token is not None:
            raise IdentityError("CONNECTION_DENIED", "Log out of the current test session first.")
        if not is_manual_code(code):
            _digest(code)
        data = self._call("POST","exchange",{"code":code})
        if type(data) is not dict or "access_token" not in data:
            raise IdentityError("CONNECTION_DENIED","Unexpected account session response.")
        token = data.pop("access_token")
        _digest(token)
        view = self._view(data)
        self._token, self._session = token, view
        return view

    def session(self):
        if self._token is None:
            raise IdentityError("CONNECTION_DENIED","No active account connection.")
        try:
            result = self._view(self._call("GET","session",token=self._token))
            if result != self._session:
                raise IdentityError("CONNECTION_DENIED", "Account identity or expiry changed.")
            return result
        except IdentityError:
            self._token, self._session = None, None
            raise

    def logout(self):
        token = self._token
        self._token, self._session = None, None
        if token is None:
            return
        try:
            result = self._call("POST","logout",{},token=token)
        except IdentityError as exc:
            raise IdentityError("CONNECTION_UNAVAILABLE","Local access cleared; logout result unconfirmed.") from exc
        if result!={"status":"logged-out"}:
            raise IdentityError("CONNECTION_UNAVAILABLE","Local access cleared; logout result unconfirmed.")
