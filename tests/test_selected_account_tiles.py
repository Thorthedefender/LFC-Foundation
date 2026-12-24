"""Real literal-loopback local status tiles, no privileged browser operations."""
from http.client import HTTPConnection
from pathlib import Path
from threading import Thread
from urllib.parse import urlencode,urlsplit
from html.parser import HTMLParser
from unittest import TestCase
import sys

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/"scripts"))
from native_bench.selected_account_tiles import SelectedTiles


class Nonce(HTMLParser):
    def __init__(self,html):
        super().__init__();self.value=None;self.feed(html)
    def handle_starttag(self,tag,attrs):
        values=dict(attrs)
        if tag=="input" and values.get("name")=="csrf":self.value=values.get("value")


class Gateway:
    origin="https://192.168.1.143:34567";fingerprint="a"*64
    def active(self):return True
    def remaining(self):return 300


class SelectedTileTests(TestCase):
    def test_status_csrf_stop_and_separate_operator_cookie(self):
        browser={"mode":"private","network_scope":"private-peer-allowlist",
                 "origin":"https://192.168.1.143:34568","fingerprint":"b"*64}
        calls=[]
        def status():
            calls.append(True)
            return {"generation_id":"g-synthetic","stores":{"staff":{"owner":"LFC-Staff-System","applied_migrations":18,
                "database_bytes":100,"counts":{"ordinary_role_counts":{"volunteer":2}}}}}
        with SelectedTiles(Gateway(),Path("/tmp/synthetic-trust"),browser,data_status=status) as server:
            thread=Thread(target=server.serve_forever,daemon=True);thread.start()
            def req(path="/",fields=None,*,cookie=None,status=200,extra=None):
                head=dict(extra or {})
                if cookie:head["Cookie"]=cookie
                if fields is not None:
                    head.setdefault("Origin",server.origin);head["Content-Type"]="application/x-www-form-urlencoded"
                endpoint=urlsplit(server.origin);conn=HTTPConnection(endpoint.hostname,endpoint.port,timeout=5)
                try:
                    conn.request("GET" if fields is None else "POST",path,urlencode(fields) if fields is not None else None,head)
                    res=conn.getresponse();body=res.read().decode()
                    self.assertEqual(res.status,status)
                    return body,dict(res.headers)
                finally:conn.close()
            try:
                html,_=req();self.assertNotIn(Gateway.origin,html)
                req("/stores",status=403);self.assertEqual(calls,[])
                req(extra={"Host":"wrong.invalid"},status=403)
                req(extra={"X-Forwarded-Host":"wrong.invalid"},status=403)
                req("/signin",{"code":server.access.code},extra={"Origin":"http://other.invalid"},status=403)
                _,headers=req("/signin",{"code":server.access.code},status=303)
                cookie=headers["Set-Cookie"].split(";",1)[0]
                self.assertTrue(cookie.startswith("lfc_selected_operator="))
                stale="lfc_local="+cookie.split("=",1)[1]
                html,_=req(cookie=stale);self.assertNotIn(Gateway.origin,html)
                html,_=req(cookie=cookie)
                self.assertIn(Gateway.origin,html);self.assertIn(browser["origin"],html)
                self.assertIn("private-browser-ca.der",html)
                self.assertEqual(calls,[])
                stores,_=req("/stores",cookie=cookie);self.assertIn("LFC-Staff-System",stores);self.assertEqual(calls,[True])
                self.assertNotIn("value='enroll'",html);self.assertNotIn("value='role'",html)
                csrf=Nonce(html).value;self.assertIsNotNone(csrf)
                req("/action",{"action":"stop","csrf":"invalid"},cookie=cookie,status=403)
                req("/action",{"action":"role-change","csrf":csrf},cookie=cookie,status=400)
                self.assertTrue(server.active())
                html,_=req(cookie=cookie);csrf=Nonce(html).value
                _,headers=req("/action",{"action":"stop","csrf":csrf},cookie=cookie)
                self.assertIn("Max-Age=0",headers["Set-Cookie"])
                self.assertFalse(server.active())
                self.assertTrue(server.gateway.active())  # only its session owner closes it
            finally:server.shutdown();thread.join(3)

    def test_combined_browser_label_without_new_operator_authority(self):
        from native_bench.selected_account_tiles import page
        browser={"mode":"private","network_scope":"private-peer-allowlist",
                 "origin":"https://192.168.1.143:34568","fingerprint":"b"*64}
        old=page(Gateway(),Path("/tmp/synthetic-trust"),"csrf",browser)
        self.assertIn(b"Attendee Website",old)
        html=page(Gateway(),Path("/tmp/synthetic-trust"),"csrf",
                  {**browser,"account_realms":("attendee","staff")})
        self.assertIn(b"Attendee + invited Staff Website",html)
        self.assertNotIn(b"value='enroll'",html)
        self.assertNotIn(b"value='role-change'",html)
