"""Selected TEST account browser, exact onsite or private peer binding.

The existing read-only public Website benchmark is not changed. Browser and
native account credentials share their respective owning stores, never their bearer
proofs or browser cookies.
"""
from contextlib import contextmanager
from hashlib import sha256
from pathlib import Path
from threading import Thread
import re
from urllib.parse import urlsplit

WEBSITE34="46f3aa879bdd9c77c3fe83d38a244b6f7bd677a1fc155e6f40d360871fa97a0f"
WEBSITE35="7a3da91d152ae32814a48260ca3a267f308ae22672f85291ef2483e3958498c5"
WEBSITE36="5733b5d6c07a25dd70172bff20006ada884666896dd608fecfe70b4f2e20defe"

from .local_staff_pin import eligible as staff_eligible,STAFF37,STAFF36,REG30,REG31


def eligible(reviewed,*,private=False,recovery=False):
    if recovery:
        from .selected_recovery_credentials import eligible as recovery_eligible
        return recovery_eligible(reviewed)
    if not staff_eligible(reviewed):return False
    versions=((35,WEBSITE35),) if private else ((34,WEBSITE34),(35,WEBSITE35))
    if reviewed["providers"]["website"]=={
        "name":"lfc-website-0.1.0-dev.36.pyz","version":"0.1.0-dev.36","sha256":WEBSITE36}:
        return reviewed["providers"]["staff"]["sha256"]==STAFF37
    return reviewed["providers"]["staff"]["sha256"]==STAFF36 and any(reviewed["providers"]["website"]=={
        "name":f"lfc-website-0.1.0-dev.{number}.pyz","version":f"0.1.0-dev.{number}","sha256":digest}
        for number,digest in versions)


@contextmanager
def selected_browser(work,stores,plan,assets,credential_uri,staff_client,provider_tls,client_tls,
                     credential,serve,gateway,*,clock,private_binding=None,recovery_artifact=None):
    from lfc_foundation.config import Config
    from lfc_foundation.data import LocalStore,StoreConfig
    from lfc_foundation.security import TlsServerPolicy
    from reg_system.identity.local_credentials import LocalAttendeeCredentials,OwningStoreIntrospector
    from reg_system.webapi import RegistrationProvider,RegistrationServer
    from reg_system.portal import PortalProvider,PortalServer
    from website.editorial.authority import Scope
    from website.integration.registration import RegistrationClient
    from website.integration.local_credentials import LocalCredentialClient
    from website.integration.attendee_sessions import AttendeeSessions
    from website.integration.local_login import LocalAttendeeLogin
    from website.runtime import WebsiteRuntime
    from website.http_server import LocalServer,Handler
    from .account_gateway import make_gateway_certificate
    from .selected_credentials import SelectedCredentialStores
    from bench_update.operator_status import _root,_private
    import stat

    if type(stores) is not SelectedCredentialStores or type(assets) is not dict or not gateway.active():
        raise ValueError("Exact selected TEST browser context required")
    recovery=stores.recovery_generation
    if recovery:
        from .selected_recovery_browser import validate
        validate(stores,recovery_artifact)
    elif (recovery_artifact is not None or stores.website_artifact_sha256 not in (WEBSITE34,WEBSITE35,WEBSITE36)
            or (private_binding is not None and stores.website_artifact_sha256==WEBSITE34)
            or (stores.website_artifact_sha256==WEBSITE36 and
                (stores.staff_artifact_sha256,stores.reg_artifact_sha256)!=(STAFF37,REG31))
            or (stores.website_artifact_sha256 in (WEBSITE34,WEBSITE35) and
                (stores.staff_artifact_sha256,stores.reg_artifact_sha256)!=(STAFF36,REG30))):
        raise ValueError("Exact selected TEST browser context required")
    stores.require_lease()
    webroot=_root(stores.staff.parent/"website")
    _private(webroot/"website.sqlite3",stat.S_ISREG)
    client="website-attendee"
    with LocalStore(StoreConfig(stores.reg,"LFC-Reg-System","test")) as store:
        trust=LocalAttendeeCredentials(store,clock=clock).trust(client)
    introspector=OwningStoreIntrospector(stores.reg,client,clock=clock)
    browser_reg=serve(RegistrationServer(RegistrationProvider(stores.reg,trust,introspector,staff_client,
        profile="test",clock=clock,badge_credential=credential,client=client),provider_tls,profile="test"))
    portal=serve(PortalServer(PortalProvider(stores.reg,trust,introspector,profile="test",clock=clock),provider_tls,profile="test"))
    reg=RegistrationClient(browser_reg,portal,client_tls,profile="test",scope=Scope(plan["org"],plan["event"]))
    creds=LocalCredentialClient(credential_uri,client_tls,profile="test")
    combined=recovery or stores.website_artifact_sha256==WEBSITE36
    modern=recovery or stores.website_artifact_sha256 in (WEBSITE35,WEBSITE36)
    options={"require_peer":True} if modern else {}
    sessions=AttendeeSessions(reg,profile="test",clock=clock,credentials=creds,**options)
    login=LocalAttendeeLogin(sessions,creds,profile="test")
    staff_login=None
    if combined:
        from .selected_staff_browser import start_staff_browser
        staff_login=start_staff_browser(stores,plan,provider_tls,client_tls,serve,clock=clock)
    recovery_options={}
    if recovery:
        from .selected_recovery_browser import mount
        recovery_options=mount(stores,recovery_artifact,login,staff_login,credential_uri,provider_tls,client_tls,serve,clock)
    runtime=WebsiteRuntime(Config(profile="test"))
    directory=work/"selected-browser";directory.mkdir(mode=0o700)
    if private_binding is None:
        bind,peers,probe="127.0.0.1",("127.0.0.1",),True
    else:
        bind,peers,_,probe=private_binding
    pem,der,key,raw=make_gateway_certificate(directory,bind)
    class SelectedHandler(Handler):
        def parse_request(self):
            if not super().parse_request():return False
            h=self.headers;origin=self.server.public_origin
            if (not gateway.active() or self.client_address[0]!="127.0.0.1"
                    or h.get_all("Host")!=[origin.removeprefix("https://")]
                    or any(name.lower().startswith("x-forwarded-") for name in h.keys())
                    or any(h.get_all(name) is not None for name in
                           ("Authorization","Forwarded","Proxy-Authorization","Transfer-Encoding","Content-Encoding","Expect","Upgrade"))
                    or len(h.get_all("Cookie",[]))>1
                    or (self.command=="POST" and h.get_all("Origin")!=[origin])
                    or (self.command!="POST" and h.get_all("Origin",[]) not in ([],[origin]))):
                self._json(403,{"code":"DENIED"});return False
            target=self.requestline.split()[1]
            if (not target.startswith("/") or target.startswith("//") or "\\" in target or "#" in target
                    or len(target)>1024 or any(ord(c)<32 or ord(c)>=127 for c in target)):
                self._json(403,{"code":"DENIED"});return False
            parsed=urlsplit(target)
            path=parsed.path
            if parsed.query or parsed.scheme or parsed.netloc:
                self._json(403,{"code":"DENIED"});return False
            if self.command=="GET":
                allowed=(path in ("/","/registration","/attendee","/attendee/signin","/attendee/create","/attendee/password")
                         or path in self.server.assets or re.fullmatch(r"/attendee/orders/[a-f0-9-]{36}",path))
            elif self.command=="POST":
                # Only account/profile/free registration actions, no privacy
                # deletion/export, payment or staff/editorial administration.
                allowed=path in {"/attendee/signin","/attendee/create","/attendee/password","/attendee/profile",
                    "/attendee/profile-change","/attendee/reserve","/attendee/checkout","/attendee/badge",
                    "/attendee/order-badge","/attendee/new-cart","/attendee/logout"}
            else:allowed=False
            if not allowed:self._json(404,{"code":"NOT_FOUND"});return False
            return True

    class Browser(LocalServer):
        @property
        def handler_class(self):return SelectedHandler
    runtime.start()
    try:
        browser_tls=TlsServerPolicy(pem,key)
        if combined:
            from website.private_training_site import PrivateTrainingBinding,PrivateTrainingServer
            def server_factory():
                return PrivateTrainingServer(PrivateTrainingBinding(bind,tuple(peers),gateway.remaining(),probe),
                    0,runtime,browser_tls,assets,webroot,registration=reg,attendee_sessions=sessions,
                    attendee_login=login,staff_account_login=staff_login,**recovery_options)
        elif modern:
            from website.private_attendee_bench import PrivateAttendeeBinding,PrivateAttendeeServer
            def server_factory():
                return PrivateAttendeeServer(PrivateAttendeeBinding(bind,tuple(peers),gateway.remaining(),probe),
                    0,runtime,browser_tls,assets,webroot,
                    registration=reg,attendee_sessions=sessions,attendee_login=login)
        else:
            def server_factory():
                return Browser(0,runtime,browser_tls,assets,webroot,
                    registration=reg,attendee_sessions=sessions,attendee_login=login)
        with server_factory() as server:
            thread=Thread(target=server.serve_forever,daemon=True);thread.start()
            try:
                yield {"origin":server.public_origin,"certificate":der,"fingerprint":sha256(raw).hexdigest(),
                       "network_scope":"loopback-only" if probe else "private-peer-allowlist",
                       "mode":"private" if private_binding is not None else "onsite",
                       "account_realms":("attendee","staff") if combined else ("attendee",)}
            finally:
                server.shutdown();thread.join(3)
                # Invalidate the local cookie map before best-effort upstream
                # revocation. No cookie or credential value leaves the process.
                from .selected_staff_browser import invalidate_sessions
                invalidate_sessions(sessions,creds)
                if staff_login is not None:
                    invalidate_sessions(staff_login.sessions,staff_login.sessions.client)
    finally:
        runtime.stop()
