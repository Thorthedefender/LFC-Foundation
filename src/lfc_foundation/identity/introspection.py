"""RFC 7662 request/response seam and verified HTTPS adapter."""
from urllib.parse import urlencode
from hmac import compare_digest
from ..communication import HttpTransport, Request, Response, TransportError, CommunicationError
from ..communication.json_body import decode_body
from ..values import new_id
from .claims import validate_https_uri, validate_token
from .errors import IdentityError


def build_introspection_request(path,token,service_credential):
    """Build POST form with explicitly supplied confidential-client bearer proof."""
    validate_token(token)
    validate_token(service_credential)
    if compare_digest(token,service_credential):
        raise IdentityError('INTROSPECTION_CONFIG','Access proof and client credential must be distinct.')
    data=urlencode({"token":token,"token_type_hint":"access_token"}).encode("ascii")
    try:
        return Request("POST",path,{"Accept":"application/json",
                         "Content-Type":"application/x-www-form-urlencoded",
                         "Authorization":"Bearer "+service_credential,
                         "X-Correlation-ID":new_id()},data)
    except CommunicationError as exc:
        raise IdentityError("INTROSPECTION_CONFIG","Invalid introspection request configuration.") from exc


def parse_introspection_response(response):
    if type(response) is not Response or response.status!=200:
        raise IdentityError("IDENTITY_UNAVAILABLE","Introspection provider did not verify proof.")
    if response.headers.get("content-type","").split(";",1)[0].strip().lower()!="application/json":
        raise IdentityError("IDENTITY_UNAVAILABLE","Unexpected introspection response type.")
    try:
        data=decode_body(response.body)
    except CommunicationError as exc:
        raise IdentityError("IDENTITY_UNAVAILABLE","Invalid introspection response.") from exc
    if type(data) is not dict or type(data.get("active")) is not bool:
        raise IdentityError("CLAIMS_INVALID","Invalid introspection response claims.")
    return data


class HttpsIntrospectionClient:
    """Verified HTTPS only; never retries credential-bearing introspection requests."""
    def __init__(self,endpoint,credential_supplier,*,timeout=5,tls_policy=None):
        parsed=validate_https_uri(endpoint)
        if not callable(credential_supplier) or type(timeout) not in (int,float) or not 0<timeout<=30:
            raise IdentityError("INTROSPECTION_CONFIG","Invalid introspection configuration.")
        if parsed.path in ("","/"):
            raise IdentityError("INTROSPECTION_CONFIG","Explicit introspection path required.")
        try:
            self._transport=HttpTransport("https://"+parsed.netloc,tls_policy=tls_policy)
        except CommunicationError as exc:
            raise IdentityError("INTROSPECTION_CONFIG","Invalid introspection origin.") from exc
        self._path=parsed.path
        self._credential_supplier=credential_supplier
        self._timeout=timeout

    def inspect(self,token):
        try:
            credential=self._credential_supplier()
            request=build_introspection_request(self._path,token,credential)
            response=self._transport.send(request,self._timeout)
        except IdentityError:
            raise
        except (CommunicationError,TransportError) as exc:
            raise IdentityError("IDENTITY_UNAVAILABLE","Introspection failed closed.") from exc
        except Exception as exc:
            raise IdentityError("IDENTITY_UNAVAILABLE","Introspection credential unavailable.") from exc
        return parse_introspection_response(response)
