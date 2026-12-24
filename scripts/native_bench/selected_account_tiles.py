"""Literal-loopback selected TEST session status tiles, no secret/role actions."""
from html import escape
from http.cookies import SimpleCookie,CookieError
from http.server import HTTPServer
from pathlib import Path
from time import monotonic
import sys

# The profile console is a reviewed local operator boundary, not an owner UI.
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"operator"))
from pi2_web_console import LocalAccess,TileHandler,html_page,login_page,read_form,ACCESS_SECONDS


def _text(value):return escape(str(value),quote=True)


def page(gateway,output,csrf,browser=None,*,data_status=None,show_stores=False):
    token=f"<input type='hidden' name='csrf' value='{_text(csrf)}'>"
    native=("<section class='tile'><h2>Native account connection</h2><pre>"+_text(gateway.origin)+
            "\nSHA-256: "+_text(gateway.fingerprint)+"</pre><p>Public Windows trust file:</p><pre>"+
            _text(output/"lfc-public-test-ca.der")+"</pre><p>Use only an approved private client.</p></section>")
    website=""
    if browser is not None:
        prefix="private-browser" if browser["mode"]=="private" else "onsite-browser"
        scope="This bench only" if browser["network_scope"]=="loopback-only" else "Approved private peers only"
        title="Attendee + invited Staff Website" if browser.get("account_realms")==("attendee","staff") else "Attendee Website"
        website=("<section class='tile'><h2>"+title+"</h2><p>"+scope+"</p><pre>"+
                 _text(browser["origin"])+"\nSHA-256: "+_text(browser["fingerprint"])+"</pre><p>Public browser trust file:</p><pre>"+
                 _text(output/("lfc-"+prefix+"-ca.der"))+"</pre></section>")
    stores=""
    if data_status is not None:
        stores="<section class='tile'><h2>Selected databases</h2><p>Read-only owning database verification and synthetic counts.</p><a class='button' href='/stores'>Verify database status</a>"
        if show_stores:
            try:
                data=data_status()
                stores+="<p>Generation: "+_text(data["generation_id"])+"</p><p>Integrity, owning identity and exact schema verified. No live service health claim.</p>"
                for name,value in data["stores"].items():
                    stores+="<h3>"+_text(value["owner"])+"</h3><p>Applied migrations: "+_text(value["applied_migrations"])+"<br>Database bytes: "+_text(value["database_bytes"])+"</p><dl>"
                    for label,count in value["counts"].items():
                        if isinstance(count,dict):
                            for role,number in count.items():stores+="<dt>"+_text(role)+"</dt><dd>"+_text(number)+"</dd>"
                        else:stores+="<dt>"+_text(label.replace("_"," "))+"</dt><dd>"+_text(count)+"</dd>"
                    stores+="</dl>"
            except (ValueError,OSError,RuntimeError,KeyError,TypeError):
                stores+="<p>Selected database verification unavailable; no data changed.</p>"
        stores+="</section>"
    return html_page("<div class='grid'><section class='tile'><h2>Selected persistent TEST session</h2>"
        "<p>Remaining: <strong>"+_text(gateway.remaining())+" seconds</strong></p>"
        "<p>Native attendee and invited Staff accounts share the selected owning training databases. "
        "Stopping closes the temporary connection, not the accounts or database.</p><a class='button' href='/'>Refresh status</a></section>"+
        native+website+stores+
        "<section class='tile'><h2>Local operator</h2><p>Enrollment and ordinary role review remain in the explicit local terminal"
        "; no privileged commands, credential display or pairing codes in these tiles.</p>"
        "<form method='post' action='/action'>"+token+"<input type='hidden' name='action' value='stop'>"
        "<button class='stop'>Stop this TEST session</button></form></section></div>")


class SelectedTiles(HTTPServer):
    def __init__(self,gateway,output,browser=None,*,clock=monotonic,data_status=None):
        self.gateway,self.output,self.browser=gateway,output,browser
        self.data_status=data_status
        self.access=LocalAccess(clock=clock)
        self.stopped=False
        super().__init__(("127.0.0.1",0),SelectedTilesHandler)
        self.authority=f"127.0.0.1:{self.server_port}";self.origin="http://"+self.authority;self.timeout=.25

    def active(self):
        return not self.stopped and self.gateway.active() and self.access.clock()<self.access.deadline

    def handle_error(self,*args):
        pass


class SelectedTilesHandler(TileHandler):
    def _cookie(self):
        values=self.headers.get_all("Cookie") or []
        if len(values)!=1 or len(values[0])>512:return None
        try:
            jar=SimpleCookie(values[0]);return jar["lfc_selected_operator"].value if "lfc_selected_operator" in jar else None
        except CookieError:return None

    def _local(self,*,post=False):
        return super()._local(post=post) and not any(name.lower().startswith("x-forwarded-") for name in self.headers.keys()) and self.headers.get("Authorization") is None

    def do_GET(self):
        if not self._local() or not self.server.active():return self._reply(403)
        server=self.server
        if self.path not in ("/","/stores") or (self.path=="/stores" and server.data_status is None):return self._reply(404)
        if not server.access.active(self._cookie()):return self._reply(200,login_page()) if self.path=="/" else self._reply(403)
        return self._reply(200,page(server.gateway,server.output,server.access.csrf,server.browser,data_status=server.data_status,show_stores=self.path=="/stores"))

    def do_POST(self):
        if not self._local(post=True) or not self.server.active():return self._reply(403)
        if self.path not in ("/signin","/action"):return self._reply(404)
        try:form=read_form(self.headers,self.rfile)
        except (ValueError,UnicodeError,TimeoutError):return self._reply(400)
        server=self.server;access=server.access
        if self.path=="/signin":
            if set(form)!={"code"} or not access.sign_in(form["code"]):return self._reply(403)
            return self._reply(303,cookie=f"lfc_selected_operator={access.session}; HttpOnly; SameSite=Strict; Path=/; Max-Age={ACCESS_SECONDS}",redirect="/")
        if set(form)!={"csrf","action"} or not access.consume(self._cookie(),form["csrf"]):return self._reply(403)
        if form["action"]!="stop":return self._reply(400)
        access.sign_out();server.stopped=True
        return self._reply(200,html_page("<p>Selected TEST connection is stopping. Persistent accounts remain.</p>"),
            cookie="lfc_selected_operator=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0")


def run_selected_tiles(gateway,output,browser=None,*,data_status=None):
    from .selected_account_terminal import export_selected_trust
    export_selected_trust(gateway,output,browser)
    with SelectedTiles(gateway,output,browser,data_status=data_status) as server:
        print("Onsite selected TEST session status tiles:",server.origin,flush=True)
        print("One-use local operator access code:",server.access.code,flush=True)
        try:
            while server.active():server.handle_request()
        except KeyboardInterrupt:pass
    print("Selected TEST session stopping; owning databases remain.",flush=True)
