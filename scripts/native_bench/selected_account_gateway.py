"""Bounded selected TEST account origin without any paired or privileged lane."""
from contextlib import contextmanager
from hashlib import sha256
from http.client import HTTPSConnection, HTTPException
from http.server import HTTPServer
from threading import Thread
from time import monotonic

from .account_gateway import Gateway, make_gateway_certificate


class SelectedAccountServer(HTTPServer):
    """Only reviewed local-account handlers, exact public catalog and no proxy."""
    allow_reuse_address=False
    request_queue_size=4

    def __init__(self,binding,tls,upstream_tls,plan,attendee_ports,staff_ports,badge_key,clock,*,recovery=None):
        from lfc_foundation.ecosystem.lan_bridge import BenchBinding
        from lfc_foundation.security import TlsServerPolicy,TlsClientPolicy
        from .local_attendee_gateway import LocalAttendeeGateway,PREFIX
        from .local_staff_gateway import LocalStaffGateway,LocalStaffHandler,PREFIXES
        if (type(binding) is not BenchBinding or type(tls) is not TlsServerPolicy or type(upstream_tls) is not TlsClientPolicy
                or tls.minimum_version!="1.3" or not 60<=binding.lifetime_seconds<=900):
            raise ValueError("Explicit private selected TEST binding required")
        self.binding,self.timer=binding,monotonic
        self.deadline=self.timer()+binding.lifetime_seconds
        self.lanes={};self.dispatch=None
        self._tls=tls.context()
        self.catalog_path=f"/public/v1/orgs/{plan['org']}/events/{plan['event']}/catalog"
        self.catalog_route="/connection/v1/public/provider/android-attendee"+self.catalog_path
        self.catalog_port=attendee_ports[1];self.upstream=upstream_tls.context()
        remaining=lambda:max(0,int(self.deadline-self.timer()))
        self.local_attendee=LocalAttendeeGateway(plan["org"],plan["event"],*attendee_ports,
                                               upstream_tls,clock,badge_key,remaining)
        credential,console,staff_clock=staff_ports
        self.local_staff=LocalStaffGateway(plan["org"],plan["event"],credential,console,
                                          upstream_tls,staff_clock,remaining)
        class AccountHandler(LocalStaffHandler):
            def do_GET(self):
                if self.path==self.server.catalog_route:
                    if (not self._allowed() or self.headers.get("Authorization") is not None
                            or self.headers.get("Content-Length") is not None):
                        return self._reply(403,{"code":"DENIED"})
                    return self.server.catalog(self)
                if self.path.startswith(PREFIX) or any(self.path.startswith(p) for p in PREFIXES.values()):
                    return super().do_GET()
                return self._reply(404,{"code":"NOT_FOUND"})
            def do_POST(self):
                if self.path.startswith(PREFIX) or any(self.path.startswith(p) for p in PREFIXES.values()):
                    return super().do_POST()
                return self._reply(404,{"code":"NOT_FOUND"})
        Handler=AccountHandler
        if recovery is not None:
            from .local_staff_recovery_gateway import NativeStaffRecovery,NativeStaffRecoveryHandlerMixin
            from .local_attendee_recovery_gateway import NativeAttendeeRecovery,NativeRecoveryHandlerMixin
            staff_artifact,reg_artifact,staff_port=recovery
            self.native_staff_recovery=NativeStaffRecovery(self.local_staff,staff_port,staff_artifact)
            self.native_attendee_recovery=NativeAttendeeRecovery(self.local_attendee,reg_artifact)
            class Handler(NativeStaffRecoveryHandlerMixin,NativeRecoveryHandlerMixin,AccountHandler):pass
        super().__init__((binding.bind,0),Handler)
        self.authority=f"{binding.bind}:{self.server_port}"
        self.origin="https://"+self.authority

    def active(self):
        return self.timer()<self.deadline

    def get_request(self):
        sock,addr=super().get_request()
        try:
            if not self.active() or addr[0] not in self.binding.allowed_clients:
                raise OSError("Selected TEST peer denied")
            sock.settimeout(4)
            return self._tls.wrap_socket(sock,server_side=True),addr
        except BaseException:
            sock.close();raise

    def handle_error(self,*args):
        pass

    def catalog(self,handler):
        """Fixed exact owning no-proof catalog, never a caller supplied target."""
        conn=HTTPSConnection("127.0.0.1",self.catalog_port,context=self.upstream,timeout=4)
        try:
            conn.request("GET",self.catalog_path,headers={"Accept":"application/json","Connection":"close"})
            res=conn.getresponse()
            length=res.headers.get_all("Content-Length",[])
            if (res.status!=200 or len(length)!=1 or not length[0].isdigit() or len(length[0])>6
                    or not 1<=int(length[0])<=262144 or res.headers.get_all("Content-Type")!=["application/json"]
                    or any(res.headers.get(h) is not None for h in ("Location","Set-Cookie","Transfer-Encoding","Content-Encoding"))):
                raise ValueError("Catalog unavailable")
            body=res.read(262145)
            if len(body)!=int(length[0]):
                raise ValueError("Catalog unavailable")
            return handler._raw_reply(200,body,"application/json")
        except (HTTPException,OSError,ValueError):
            return handler._reply(503,{"code":"UNAVAILABLE"})
        finally:
            conn.close()


@contextmanager
def start_selected_gateway(work,plan,binding,client_tls,attendee_ports,staff_ports,badge_key,clock,*,recovery=None):
    from lfc_foundation.ecosystem.lan_bridge import BenchBinding
    from lfc_foundation.security import TlsServerPolicy
    bind,peers,lifetime,probe=binding
    checked=BenchBinding(bind,tuple(peers),lifetime,probe)
    pem,der,key,raw=make_gateway_certificate(work,bind)
    with SelectedAccountServer(checked,TlsServerPolicy(pem,key),client_tls,plan,attendee_ports,staff_ports,badge_key,clock,recovery=recovery) as server:
        thread=Thread(target=server.serve_forever,daemon=True);thread.start()
        try:
            yield Gateway(server.origin,der,sha256(raw).hexdigest(),{},{},server)
        finally:
            server.shutdown();thread.join(3)
            server.local_staff.close();server.local_attendee.close()
