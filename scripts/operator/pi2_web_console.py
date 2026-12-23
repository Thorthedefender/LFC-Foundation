#!/usr/bin/env python3
"""Onsite loopback browser tiles for the synthetic Pi bench only.

No LAN/public listener, owner browser API, real credentials or production
operations. Uses the same OperatorController as the SSH terminal menu.
"""
from argparse import ArgumentParser
from hmac import compare_digest
from html import escape
from http.cookies import SimpleCookie, CookieError
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from secrets import token_urlsafe
from time import monotonic
from urllib.parse import parse_qs
import os
import sys

from pi2_console import KitIntegrityError, OperatorController

ACCESS_SECONDS = 900
STYLE = """body{font:16px system-ui,sans-serif;background:#101827;color:#eef3fa;
margin:0;padding:24px}main{max-width:1050px;margin:auto}
h1{margin:0}p{line-height:1.5;color:#c8d5e5}.tag{font-size:.85rem;color:#92dbc6}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(245px,1fr));gap:14px}
.tile{background:#202e43;border:1px solid #3e5069;border-radius:12px;padding:18px}
h2{font-size:1.15rem;margin:0 0 12px}button,a.button{display:inline-block;background:#2c7791;
color:white;border:0;border-radius:8px;padding:12px 16px;font:inherit;text-decoration:none;cursor:pointer}
button.stop{background:#973b48}input{box-sizing:border-box;display:block;background:#111d2d;
color:white;border:1px solid #91a8c3;border-radius:6px;padding:10px;margin:6px 0 14px;width:100%}
label{display:block}pre{white-space:pre-wrap;overflow-wrap:anywhere;background:#152235;padding:12px;
border-radius:7px;font-size:.9rem}button:focus-visible,a:focus-visible,input:focus-visible{outline:3px solid #ffdd7d}
.notice{border-left:4px solid #92dbc6;padding:12px;background:#182c37}.muted{font-size:.9rem}
code,dd{overflow-wrap:anywhere}dt{color:#c8d5e5;font-size:.85rem}dd{margin:0 0 8px;font-weight:600}form+form{margin-top:8px}
@media(max-width:480px){body{padding:14px}.grid{grid-template-columns:minmax(0,1fr)}.tile{padding:14px}}"""


class LocalAccess:
    """Single-use local code; one 15-minute session. No real account authority."""
    def __init__(self, *, clock=monotonic):
        self.clock = clock
        self.code = token_urlsafe(24)
        self.deadline = clock() + ACCESS_SECONDS
        self.session = self.csrf = None
        self.attempts = 0

    def sign_in(self, code):
        if self.code is None or self.clock() >= self.deadline or self.attempts >= 8:
            return False
        self.attempts += 1
        if not isinstance(code, str) or not code.isascii() or not compare_digest(code, self.code):
            return False
        self.code = None
        self.session, self.csrf = token_urlsafe(32), token_urlsafe(32)
        self.deadline = self.clock() + ACCESS_SECONDS
        return True

    def active(self, cookie):
        return (self.session is not None and self.clock() < self.deadline and
                isinstance(cookie, str) and cookie.isascii() and compare_digest(cookie, self.session))

    def consume(self, cookie, csrf):
        if not self.active(cookie) or not isinstance(csrf, str) or not csrf.isascii() or not compare_digest(csrf, self.csrf):
            return False
        self.csrf = token_urlsafe(32)
        return True

    def sign_out(self):
        self.session = self.csrf = None


def html_page(body):
    return ("<!doctype html><html lang='en'><head><meta charset='utf-8'>"
            "<meta name='viewport' content='width=device-width,initial-scale=1'>"
            "<title>LFC test bench | local operator</title><style>" + STYLE +
            "</style></head><body><main><p class='tag'>LFC · LOCAL SYNTHETIC BENCH</p>"
            "<h1>Operator console</h1><p>Approved local test operations only. "
            "No production, real identity, master browser control or live payment.</p>" +
            body + "</main></body></html>").encode("utf-8")


def login_page():
    return html_page("<section class='tile'><h2>Local access</h2><p>Enter the one-time access code printed "
                     "in the Pi terminal. A new console is needed after expiry.</p>"
                     "<form method='post' action='/signin'><label>One-time code"
                     "<input type='password' name='code' required autocomplete='off'></label>"
                     "<button>Open test console</button></form></section>")


def dashboard_page(controller, csrf, message="", *, logs=False):
    csrf = escape(csrf, quote=True)
    token = f"<input type='hidden' name='csrf' value='{csrf}'>"
    def form(action, label, *, fields="", danger=False):
        return ("<form method='post' action='/action'>" + token +
                f"<input type='hidden' name='action' value='{action}'>" + fields +
                f"<button{' class=stop' if danger else ''}>{label}</button></form>")
    fields = ("<label>Pi private IPv4<input name='bind' required placeholder='192.168.1.143'></label>"
              "<label>Client IPv4 addresses (spaces)<input name='clients' required "
              "placeholder='192.168.1.195 192.168.1.65'></label>")
    return html_page(
        ("<p role='status' class='notice'>" + escape(message) + "</p>" if message else "") +
        "<div class='grid'><section class='tile'><h2>Signed updater / rollback</h2>"
        "<p>Run isolated ARM diagnostic with signed cohort.</p>" + form("diagnostic", "Run diagnostic") +
        "</section><section class='tile'><h2>Connected test bench</h2><p>Private LAN allowlist, "
        "15-minute expiry.</p>" + form("bench", "Start bench", fields=fields) +
        "</section><section class='tile'><h2>Status and connection</h2><pre>" +
        escape(controller.status()) + "</pre><a class='button' href='/'>Refresh status</a></section>"
        "<section class='tile'><h2>Kit integrity</h2><p>Read-only checksum diagnosis; signed wrapper still verifies.</p>"+form("verify","Verify files")+"</section>"
        "<section class='tile'><h2>Logs</h2><p>Private local startup log. Redact before sharing.</p>"
        "<a class='button' href='/logs'>View logs</a></section>"
        "<section class='tile'><h2>Stop test</h2><p>Stop only this console's synthetic process.</p>" +
        form("stop", "Stop test", danger=True) + "</section>"
        "<section class='tile'><h2>Local session</h2><p>Session expires after 15 minutes. Exit with Ctrl+C in terminal."
        "</p>" + form("signout", "Sign out") + "</section></div>" +
        ("<section class='tile'><h2>Private bounded logs</h2><pre>" + escape(controller.logs()) +
         "</pre></section>" if logs else ""))


def read_form(headers, stream):
    raw = headers.get_all("Content-Length") or []
    if (len(raw) != 1 or not raw[0].isdigit() or not 0 < int(raw[0]) <= 2048 or
            headers.get("Content-Type") != "application/x-www-form-urlencoded" or
            headers.get("Transfer-Encoding") is not None):
        raise ValueError("Bad form framing.")
    length = int(raw[0])
    data = stream.read(length)
    if len(data) != length:
        raise ValueError("Truncated form.")
    parsed = parse_qs(data.decode("utf-8"), keep_blank_values=True, strict_parsing=True, max_num_fields=5)
    if any(len(values) != 1 for values in parsed.values()):
        raise ValueError("Duplicate form fields.")
    return {key: value[0] for key, value in parsed.items()}


class LocalTiles(HTTPServer):
    def __init__(self, controller, port=0, *, clock=monotonic):
        self.controller = controller
        self.access = LocalAccess(clock=clock)
        self.message = ""
        super().__init__(("127.0.0.1", port), TileHandler)
        self.authority = f"127.0.0.1:{self.server_port}"
        self.origin = "http://" + self.authority


class TileHandler(BaseHTTPRequestHandler):
    server_version = "LFC-local-test"
    sys_version = ""

    def setup(self):
        super().setup()
        self.connection.settimeout(5)

    def log_message(self, *args):
        pass

    def _reply(self, status, body=b"", *, cookie=None, redirect=None):
        self.send_response(status)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        # A no-referrer navigation form makes Chromium send Origin: null.
        # Same-origin keeps the exact POST Origin check and never sends a
        # referrer off this literal-loopback origin.
        self.send_header("Referrer-Policy", "same-origin")
        self.send_header("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'")
        self.send_header("Connection", "close")
        if cookie is not None:
            self.send_header("Set-Cookie", cookie)
        if redirect:
            self.send_header("Location", redirect)
        self.end_headers()
        if body:
            self.wfile.write(body)
        self.close_connection = True

    def _local(self, *, post=False):
        if (self.client_address[0] != "127.0.0.1" or self.headers.get_all("Host") != [self.server.authority]
                or self.headers.get("Forwarded") is not None or self.headers.get("X-Forwarded-For") is not None):
            return False
        if self.headers.get("Sec-Fetch-Site") not in (None, "same-origin", "none"):
            return False
        return not post or self.headers.get_all("Origin") == [self.server.origin]

    def _cookie(self):
        values = self.headers.get_all("Cookie") or []
        if len(values) != 1 or len(values[0]) > 512:
            return None
        try:
            jar = SimpleCookie(values[0])
            return jar["lfc_local"].value if "lfc_local" in jar else None
        except CookieError:
            return None

    def do_GET(self):
        if not self._local():
            return self._reply(403)
        if self.path not in ("/", "/logs"):
            return self._reply(404)
        if not self.server.access.active(self._cookie()):
            return self._reply(200, login_page()) if self.path == "/" else self._reply(403)
        return self._reply(200, dashboard_page(self.server.controller, self.server.access.csrf,
                                               self.server.message, logs=self.path == "/logs"))

    def do_POST(self):
        if not self._local(post=True):
            return self._reply(403)
        if self.path not in ("/signin", "/action"):
            return self._reply(404)
        try:
            form = read_form(self.headers, self.rfile)
        except (ValueError, UnicodeError, TimeoutError):
            return self._reply(400)
        access = self.server.access
        if self.path == "/signin":
            if set(form) != {"code"} or not access.sign_in(form["code"]):
                return self._reply(403, html_page("<p>Access code denied or expired.</p><a href='/'>Back</a>"))
            # HTTP is literal host loopback only. This is NOT a real LFC session cookie.
            cookie = f"lfc_local={access.session}; HttpOnly; SameSite=Strict; Path=/; Max-Age={ACCESS_SECONDS}"
            return self._reply(303, cookie=cookie, redirect="/")
        if not access.consume(self._cookie(), form.get("csrf")):
            return self._reply(403)
        action = form.get("action")
        controller = self.server.controller
        try:
            if action == "bench" and set(form) == {"action", "csrf", "bind", "clients"}:
                controller.start_bench(form["bind"], form["clients"].split())
                self.server.message = "Synthetic LAN bench starting. Refresh status."
            elif set(form) == {"action", "csrf"} and action in ("diagnostic", "stop", "signout", "verify"):
                if action == "signout":
                    access.sign_out()
                    return self._reply(303, cookie="lfc_local=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0", redirect="/")
                if action == "diagnostic":
                    controller.start_diagnostic()
                    self.server.message = "Signed synthetic updater diagnostic starting."
                elif action == "verify":
                    self.server.message = controller.verify_kit()
                else:
                    self.server.message = controller.stop()
            else:
                return self._reply(400)
        except KitIntegrityError as exc:
            self.server.message = str(exc)
        except (ValueError, OSError):
            self.server.message = "Test action denied or unavailable. Check LAN addresses and current status."
        return self._reply(303, redirect="/")


def main():
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("--kit", type=Path, default=Path.cwd())
    parser.add_argument("--port", type=int, default=8765)
    args = parser.parse_args()
    if os.geteuid() == 0 or not 1024 <= args.port <= 65535:
        print("Use an ordinary user and an unprivileged loopback port.", file=sys.stderr)
        return 2
    controller = None
    try:
        controller = OperatorController(args.kit)
        with LocalTiles(controller, args.port) as server:
            print("LFC synthetic onsite browser console:", server.origin, flush=True)
            print("One-time LOCAL access code (do not share):", server.access.code, flush=True)
            print("Only loopback; no production, no LAN exposure. Ctrl+C stops the local console.", flush=True)
            server.serve_forever()
    except KeyboardInterrupt:
        pass
    except (OSError, ValueError) as exc:
        print("Local tiles unavailable:", exc, file=sys.stderr)
        return 2
    finally:
        if controller and not controller.close():
            print("Test still stopping. Its fixture expires independently.", file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
