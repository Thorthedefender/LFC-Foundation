"""Literal-loopback onsite account bench controls, no owner/browser API."""
from contextlib import contextmanager
from pathlib import Path
from html import escape
from http.server import HTTPServer
from threading import Thread
from time import monotonic
import sys

# Reuse the independently tested local access fence and request parser. This
# operator module is not the stdlib operator package.
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"operator"))
from pi2_web_console import LocalAccess,TileHandler,read_form,html_page,login_page,ACCESS_SECONDS

def page(gateway,csrf,code=None,website=None,qr=None):
    hidden=f"<input type='hidden' name='csrf' value='{escape(csrf,quote=True)}'>"
    def button(action,label):
        return f"<form method='post' action='/action'>{hidden}<input type='hidden' name='action' value='{action}'><button>{label}</button></form>"
    def pairing_buttons(client,label):
        return (button("qr-"+client,"Scan pairing QR") if gateway.qr_available(client) else "")+button(client,label)+(button("manual-"+client,"New 9-digit manual code") if gateway.manual_available(client) else "")
    return html_page(
        "<section class='tile'><h2>Verified test account origin</h2><pre>"+escape(gateway.origin)+"\nSHA-256: "+escape(gateway.fingerprint)+
        "</pre><p>Use the public DER from the terminal export for Windows. Independently confirm the SHA from this local console.</p></section>"+
        ("<section class='tile'><h2>Public Website</h2><pre>"+escape(website)+"</pre><p>Viewable published pages only.</p></section>" if website else "")+
        ("<section class='tile' id='pair-qr'><h2>Scan one-use pairing QR</h2>"+qr+"<p>Only scan from this verified local operator display. Expires in 120 seconds. Do not share or save.</p></section>" if qr else "")+
        ("<section class='tile'><h2>One-use code (120 seconds)</h2><p><code id='pair-code'>"+escape(code)+"</code></p><p>Transfer only to the selected synthetic test device. The response is marked no-store; the code is not persisted by the server.</p></section>" if code else "")+
        "<div class='grid'><section class='tile'><h2>Windows staff</h2>"+pairing_buttons("windows-staff","New staff code")+
        "</section><section class='tile'><h2>Android attendee</h2>"+
        ("<p>Synthetic native signup/sign-in enabled on the same address. Accounts and data in this disposable session are not production.</p>"
         if getattr(gateway,"local_attendee_available",lambda:False)() else "")+pairing_buttons("android-attendee","New attendee code")+
        "</section><section class='tile'><h2>Android staff</h2>"+pairing_buttons("android-staff","New staff code")+
        "</section><section class='tile'><h2>Local operator</h2>"+button("signout","Sign out")+button("stop","Stop synthetic account bench")+
        "</section></div><a href='/'>Refresh</a>")

class AccountTiles(HTTPServer):
    def __init__(self,gateway,website=None,*,clock=monotonic):
        self.gateway,self.access,self.stopped=gateway,LocalAccess(clock=clock),False
        self.website=website
        super().__init__(("127.0.0.1",0),AccountTileHandler)
        self.authority=f"127.0.0.1:{self.server_port}";self.origin="http://"+self.authority;self.timeout=.25
    def handle_error(self,request,client_address):pass
    def active(self):return not self.stopped and self.gateway.active()

class AccountTileHandler(TileHandler):
    def do_GET(self):
        if not self._local() or not self.server.active():return self._reply(403)
        if self.path!="/":return self._reply(404)
        if not self.server.access.active(self._cookie()):return self._reply(200,login_page())
        return self._reply(200,page(self.server.gateway,self.server.access.csrf,website=self.server.website))
    def do_POST(self):
        if not self._local(post=True) or not self.server.active():return self._reply(403)
        if self.path not in ("/signin","/action"):return self._reply(404)
        try:form=read_form(self.headers,self.rfile)
        except (ValueError,UnicodeError,TimeoutError):return self._reply(400)
        access=self.server.access
        if self.path=="/signin":
            if set(form)!={"code"} or not access.sign_in(form["code"]):return self._reply(403)
            cookie=f"lfc_local={access.session}; HttpOnly; SameSite=Strict; Path=/; Max-Age={ACCESS_SECONDS}"
            return self._reply(303,cookie=cookie,redirect="/")
        if set(form)!={"action","csrf"} or not access.consume(self._cookie(),form["csrf"]):return self._reply(403)
        action=form["action"]
        if action in ("signout","stop"):
            access.sign_out()
            if action=="stop":self.server.stopped=True
            return self._reply(200,html_page("<p>Local operator signed out.</p>" if action=="signout" else "<p>Synthetic account bench stopping.</p>"),
                cookie="lfc_local=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0")
        manual=action.startswith("manual-")
        qr=action.startswith("qr-")
        client=action.removeprefix("manual-") if manual else action.removeprefix("qr-") if qr else action
        if client not in ("windows-staff","android-attendee","android-staff"):return self._reply(400)
        if qr and not self.server.gateway.qr_available(client):return self._reply(409,html_page("<p>QR pairing unavailable for this runtime.</p><a href='/'>Back</a>"))
        if manual and not self.server.gateway.manual_available(client):return self._reply(409,html_page("<p>Manual pairing unavailable for this runtime.</p><a href='/'>Back</a>"))
        if qr:
            try:
                from .pairing_qr import svg
                rendered=svg(self.server.gateway.qr(client))
            except (ValueError,RuntimeError):return self._reply(409,html_page("<p>QR unavailable. Request a fresh manual code.</p><a href='/'>Back</a>"))
            return self._reply(200,page(self.server.gateway,access.csrf,website=self.server.website,qr=rendered))
        try:code=self.server.gateway.code(client,manual=True) if manual else self.server.gateway.code(client)
        except (ValueError,RuntimeError):return self._reply(409,html_page("<p>Code unavailable. Refresh status.</p><a href='/'>Back</a>"))
        # Only the authorized POST response contains this newly generated code.
        return self._reply(200,page(self.server.gateway,access.csrf,code,self.server.website))

def run_tiles(gateway,website=None):
    with AccountTiles(gateway,website) as server:
        print("Onsite local operator tiles:",server.origin,flush=True)
        print("One-use local operator access code:",server.access.code,flush=True)
        print("Private account gateway:",gateway.origin,flush=True)
        print("Independent gateway SHA-256:",gateway.fingerprint,flush=True)
        while server.active():server.handle_request()

@contextmanager
def fixture_tiles(gateway):
    with AccountTiles(gateway) as server:
        thread=Thread(target=server.serve_forever,daemon=True);thread.start()
        try:yield server
        finally:server.shutdown();thread.join(3)

def verify_tiles(gateway):
    from http.client import HTTPConnection,HTTPSConnection
    from urllib.parse import urlencode,urlsplit
    from lfc_foundation.security import TlsClientPolicy
    import re,json
    with fixture_tiles(gateway) as server:
        def request(path="/",fields=None,cookie=None,origin=None,host=None):
            headers={}
            if cookie:headers["Cookie"]=cookie
            if host:headers["Host"]=host
            if fields is not None:
                headers.update({"Content-Type":"application/x-www-form-urlencoded","Origin":origin or server.origin})
            conn=HTTPConnection("127.0.0.1",server.server_port,timeout=4)
            try:
                conn.request("GET" if fields is None else "POST",path,body=None if fields is None else urlencode(fields),headers=headers)
                response=conn.getresponse();return response.status,response.read().decode(),response.getheader("Set-Cookie")
            finally:conn.close()
        assert request()[0]==200 and "pair-code" not in request()[1]
        assert request(host="evil.invalid")[0]==403
        code=server.access.code
        assert request("/signin",{"code":code},origin="http://evil.invalid")[0]==403
        status,_,cookie=request("/signin",{"code":code});assert status==303 and "HttpOnly" in cookie and "SameSite=Strict" in cookie
        cookie=cookie.split(";",1)[0]
        assert request("/signin",{"code":code})[0]==403
        csrf=server.access.csrf
        assert request("/action",{"action":"windows-staff","csrf":csrf})[0]==403
        status,html,_=request("/action",{"action":"windows-staff","csrf":csrf},cookie)
        assert status==200
        pair=re.search(r"<code id='pair-code'>([A-Za-z0-9_-]{43})</code>",html).group(1)
        assert pair not in request(cookie=cookie)[1]
        assert request("/action",{"action":"windows-staff","csrf":csrf},cookie)[0]==403
        assert request("/action",{"action":"owner","csrf":server.access.csrf},cookie)[0]==400
        endpoint=urlsplit(gateway.origin)
        context=TlsClientPolicy(ca_file=gateway.certificate.with_suffix(".pem")).context()
        def exchange(verb,body=None,token=None):
            conn=HTTPSConnection(endpoint.hostname,endpoint.port,context=context,timeout=5)
            headers={"Content-Type":"application/json"}
            if token:headers["Authorization"]="Bearer "+token
            try:
                conn.request("POST","/connection/v1/windows-staff/"+verb,body=json.dumps(body),headers=headers)
                response=conn.getresponse();return response.status,json.loads(response.read())
            finally:conn.close()
        status,payload=exchange("exchange",{"code":pair});assert status==200
        assert exchange("exchange",{"code":pair})[0]==403
        assert exchange("logout",{},payload["access_token"])[0]==200
        if gateway.manual_available("windows-staff"):
            status,html,_=request("/action",{"action":"manual-windows-staff","csrf":server.access.csrf},cookie)
            assert status==200
            manual=re.search(r"<code id='pair-code'>(1[0-9]{8})</code>",html).group(1)
            assert manual not in request(cookie=cookie)[1]
            status,payload=exchange("exchange",{"code":manual});assert status==200
            assert exchange("exchange",{"code":manual})[0]==403
            assert exchange("logout",{},payload["access_token"])[0]==200
        else:
            status,html,_=request("/action",{"action":"manual-windows-staff","csrf":server.access.csrf},cookie)
            assert status==409 and "pair-code" not in html
        if gateway.qr_available("windows-staff"):
            assert "id='pair-qr'" not in request(cookie=cookie)[1]
            token_csrf=server.access.csrf
            assert request("/action",{"action":"qr-windows-staff","csrf":token_csrf})[0]==403
            status,html,_=request("/action",{"action":"qr-windows-staff","csrf":token_csrf},cookie)
            assert status==200 and "id='pair-qr'" in html and "<svg" in html and "id='pair-code'" not in html
            assert "id='pair-qr'" not in request(cookie=cookie)[1]
            assert request("/action",{"action":"qr-owner-windows","csrf":server.access.csrf},cookie)[0]==400
        else:
            status,html,_=request("/action",{"action":"qr-windows-staff","csrf":server.access.csrf},cookie)
            assert status==409 and "id='pair-qr'" not in html
        assert request("/action",{"action":"stop","csrf":server.access.csrf},cookie)[0]==200 and server.stopped
    print("Actual onsite local tiles: one-use operator login, host/origin/CSRF, code only in authorized POST, real gateway exchange and replay denial, stop passed.")
