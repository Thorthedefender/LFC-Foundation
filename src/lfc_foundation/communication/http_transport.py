"""Standard-library HTTPS adapter and explicit loopback-only cleartext test mode."""
import http.client
import ipaddress
import socket
import ssl
from time import monotonic
from urllib.parse import urlsplit

from .errors import CommunicationError, TransportError
from .types import Request, Response
from ..values.serialization import MAX_BYTES
from ..security import TlsClientPolicy, SecurityError


class HttpTransport:
    """Fixed origin, no redirects, default verified TLS, bounded response read.
    Socket-level timeout is not a hard process deadline; the client also checks
    cooperative overall monotonic budget between calls.
    """

    def __init__(self,origin:str,*,local_test:bool=False,tls_policy:TlsClientPolicy|None=None):
        if type(origin) is not str or not origin.isascii() or any(ord(c)<33 or ord(c)==127 for c in origin):
            raise CommunicationError("INVALID_ORIGIN","Invalid fixed origin.")
        if type(local_test) is not bool:
            raise CommunicationError("INVALID_ORIGIN","Invalid local test flag.")
        try:
            parsed=urlsplit(origin)
            host=parsed.hostname
            port=parsed.port
        except ValueError as exc:
            raise CommunicationError("INVALID_ORIGIN","Invalid fixed origin.") from exc
        if (not host or parsed.username is not None or parsed.password is not None
            or parsed.path not in ("","/") or parsed.query or parsed.fragment
            or parsed.scheme not in ("https","http")):
            raise CommunicationError("INVALID_ORIGIN","Expected HTTPS origin with no path, query or credentials.")
        if parsed.scheme=="http":
            try:
                loopback=ipaddress.ip_address(host).is_loopback
            except ValueError:
                loopback=False
            if not local_test or not loopback or tls_policy is not None:
                raise CommunicationError("TLS_REQUIRED","HTTP allowed only for explicit literal loopback test.")
        elif local_test:
            raise CommunicationError("INVALID_ORIGIN","Local cleartext test flag only applies to loopback HTTP.")
        if tls_policy is not None and type(tls_policy) is not TlsClientPolicy:
            raise CommunicationError('TLS_CONFIG','Invalid TLS policy.')
        self._policy=tls_policy if tls_policy is not None else TlsClientPolicy()
        self._host,self._port,self._tls=host,port,parsed.scheme=="https"

    def send(self,request:Request,timeout:float)->Response:
        if not self._tls and "authorization" in request.headers:
            raise TransportError(transient=False)
        connection=None
        end=monotonic()+timeout
        try:
            connection=(
                http.client.HTTPSConnection(self._host,self._port,timeout=timeout,context=self._policy.context())
                if self._tls else http.client.HTTPConnection(self._host,self._port,timeout=timeout))
            connection.request(request.method,request.path,body=request.body,headers=dict(request.headers))
            reply=connection.getresponse()
            headers={}
            # Only extract fields our client needs; reject duplicates for those fields.
            for name in ("Content-Type","Retry-After","X-Correlation-ID"):
                values=reply.headers.get_all(name,[])
                if len(values)>1:
                    raise TransportError(transient=False)
                if values:
                    headers[name]=values[0]
            body=bytearray()
            while True:
                remaining=end-monotonic()
                if remaining<=0:
                    raise TransportError(transient=True)
                if connection.sock is not None:
                    connection.sock.settimeout(remaining)
                chunk=reply.read1(min(65536,MAX_BYTES+1-len(body)))
                if not chunk:
                    break
                body.extend(chunk)
                if len(body)>MAX_BYTES:
                    raise TransportError(transient=False)
            if request.method!='HEAD' and reply.length not in (None,0):
                raise TransportError(transient=True)
            return Response(reply.status,headers,bytes(body))
        except (ssl.SSLError, http.client.InvalidURL, http.client.BadStatusLine, ValueError, CommunicationError, SecurityError) as exc:
            raise TransportError(transient=False) from exc
        except (socket.timeout, TimeoutError, OSError, http.client.HTTPException) as exc:
            raise TransportError(transient=True) from exc
        finally:
            if connection is not None:
                try:
                    connection.close()
                except OSError:
                    pass
