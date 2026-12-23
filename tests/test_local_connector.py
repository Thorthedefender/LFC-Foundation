"""Actual verified TLS direct single-origin synthetic account connector tests."""
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Thread
from subprocess import run
import http.client
import json
import ssl
import unittest

from lfc_foundation.config import Config
from lfc_foundation.connector import AccountPairing, LocalConnector, ConnectionClient
from lfc_foundation.identity import IdentityError, SubjectBinding
from lfc_foundation.security import TlsClientPolicy, TlsServerPolicy
from lfc_foundation.values import new_id

TEST = Config(profile="test")
ISS = "https://synthetic.lfc.invalid"


class Directory:
    def __init__(self, realm):
        self.subject, self.actor = new_id(), new_id()
        self.binding = SubjectBinding(self.actor, realm, True)
        self.realm = realm

    def resolve(self, issuer, subject):
        if issuer == ISS and subject == self.subject:
            return self.binding
        return None


class ConnectorTests(unittest.TestCase):
    def setUp(self):
        self.temp = TemporaryDirectory()
        root = Path(self.temp.name)
        self.cert, self.key = root/"cert.pem", root/"key.pem"
        run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-sha256",
             "-keyout", str(self.key), "-out", str(self.cert), "-days", "1",
             "-subj", "/CN=LFC isolated connector", "-addext", "subjectAltName=IP:127.0.0.1"],
            check=True, capture_output=True)
        self.key.chmod(0o600)
        self.now, self.tick, self.edge_tick = 1000, 10, 10
        self.staff, self.attendee = Directory("staff"), Directory("attendee")
        self.a = self._lane("android-attendee", self.attendee)
        self.s = self._lane("windows-staff", self.staff)
        self.server = LocalConnector(TEST, TlsServerPolicy(self.cert, self.key),
                                     [self.a, self.s], timer=lambda: self.edge_tick)
        self.thread = Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.context = TlsClientPolicy(ca_file=self.cert).context()

    def _lane(self, client, directory):
        return AccountPairing(TEST, client, ISS, "lfc-" + client, directory.realm, directory,
                              staff_acr="urn:lfc:test:mfa" if directory.realm == "staff" else None,
                              clock=lambda: self.now, timer=lambda: self.tick)

    def tearDown(self):
        self.server.shutdown()
        self.thread.join(3)
        self.server.server_close()
        self.temp.cleanup()

    def request(self, method, path, *, data=None, token=None, context=None, headers=None):
        h = dict(headers or {})
        if data is not None:
            h["Content-Type"] = "application/json"
        if token is not None:
            h["Authorization"] = "Bearer " + token
        conn = http.client.HTTPSConnection("127.0.0.1", self.server.server_port, timeout=4,
                                           context=context or self.context)
        try:
            conn.connect()
            self.assertEqual(conn.sock.version(), "TLSv1.3")
            conn.request(method, "/connection/v1/" + path,
                         json.dumps(data).encode() if data is not None else None, h)
            response = conn.getresponse()
            self.assertEqual(response.getheader("Cache-Control"), "no-store")
            return response.status, json.loads(response.read())
        finally:
            conn.close()

    def test_two_accounts_one_origin_exact_scope_and_logout(self):
        status, public = self.request("GET", "status")
        self.assertEqual(status, 200)
        self.assertEqual(public["account_clients"], ["android-attendee", "windows-staff"])
        acode = self.a.create_local_code(self.attendee.subject, "reg.attendee.read-self")
        scode = self.s.create_local_code(self.staff.subject, "staff.event.read")
        self.assertNotIn(acode.code, repr(acode))
        self.assertEqual(self.request("POST", "windows-staff/exchange", data={"code":acode.code})[0],403)
        status, attendee = self.request("POST", "android-attendee/exchange", data={"code":acode.code})
        self.assertEqual(status, 200)
        self.assertEqual(attendee["actor_id"],self.attendee.actor)
        self.assertEqual(attendee["expires_at"], 2600)
        self.assertEqual(self.request("POST", "android-attendee/exchange", data={"code":acode.code})[0],403)
        token = attendee["access_token"]
        status, staff = self.request("POST", "windows-staff/exchange", data={"code":scode.code})
        self.assertEqual(status,200)
        self.assertNotEqual(staff["access_token"], token)
        self.assertEqual(self.request("GET", "windows-staff/session", token=token)[0],403)
        self.assertEqual(self.request("GET", "android-attendee/session", token=token)[1]["realm"],"attendee")
        self.assertEqual(self.request("POST", "android-attendee/logout", data={}, token=token)[0],200)
        self.assertEqual(self.request("GET", "android-attendee/session", token=token)[0],403)
        self.assertEqual(self.request("GET", "windows-staff/session", token=staff["access_token"])[0],200)

    def test_expired_code_token_rebinding_and_account_revocation(self):
        code = self.a.create_local_code(self.attendee.subject)
        self.tick += 120
        self.assertEqual(self.request("POST", "android-attendee/exchange", data={"code":code.code})[0],403)
        code = self.a.create_local_code(self.attendee.subject)
        self.attendee.binding = SubjectBinding(new_id(),"attendee",True)
        self.assertEqual(self.request("POST", "android-attendee/exchange", data={"code":code.code})[0],403)
        self.attendee.binding = SubjectBinding(self.attendee.actor,"attendee",True)
        code = self.a.create_local_code(self.attendee.subject)
        token = self.request("POST", "android-attendee/exchange", data={"code":code.code})[1]["access_token"]
        self.attendee.binding = SubjectBinding(new_id(),"attendee",True)
        self.assertEqual(self.request("GET", "android-attendee/session", token=token)[0],403)
        self.attendee.binding = SubjectBinding(self.attendee.actor,"attendee",True)
        self.assertEqual(self.request("GET", "android-attendee/session", token=token)[0],403)
        code = self.a.create_local_code(self.attendee.subject)
        token = self.request("POST", "android-attendee/exchange", data={"code":code.code})[1]["access_token"]
        self.now += 1599
        self.assertEqual(self.request("GET", "android-attendee/session", token=token)[0],200)
        self.now += 1
        self.assertEqual(self.request("GET", "android-attendee/session", token=token)[0],403)

    def test_tls_host_and_http_boundary(self):
        with self.assertRaises(ssl.SSLCertVerificationError):
            self.request("GET","status",context=ssl.create_default_context())
        self.assertEqual(self.request("GET","status",headers={"Host":"other.invalid"})[0],403)
        self.assertEqual(self.request("GET","status",headers={"X-Forwarded-For":"fd12::1"})[0],403)
        self.assertEqual(self.request("GET","owner/session")[0],404)
        self.assertEqual(self.request("POST","android-attendee/exchange",data={"code":"fake","actor_id":new_id()})[0],400)
        self.assertEqual(self.request("GET","android-attendee/session")[0],403)
        self.assertEqual(self.request("GET","status",token="fake")[0],403)
        with self.assertRaises(ValueError):
            LocalConnector(Config(), TlsServerPolicy(self.cert,self.key), [self.a])

    def test_bounded_rate(self):
        for _ in range(20):
            self.assertEqual(self.request("POST","android-attendee/exchange",data={"code":"not-valid"})[0],403)
        self.assertEqual(self.request("POST","android-attendee/exchange",data={"code":"not-valid"})[0],429)
        self.edge_tick += 60
        self.assertEqual(self.request("POST","android-attendee/exchange",data={"code":"not-valid"})[0],403)

    def test_reference_client_single_origin_pair_check_logout(self):
        client=ConnectionClient(self.server.origin,"android-attendee","attendee","lfc-android-attendee",
                                tls_policy=TlsClientPolicy(ca_file=self.cert),clock=lambda:self.now)
        code=self.a.create_local_code(self.attendee.subject)
        view=client.pair(code.code)
        self.assertEqual(view.actor_id,self.attendee.actor)
        self.assertEqual(client.session(),view)
        self.assertEqual(view.expires_at,2600)
        with self.assertRaises(IdentityError):
            client.pair(self.a.create_local_code(self.attendee.subject).code)
        client.logout()
        with self.assertRaises(IdentityError):
            client.session()
        view=client.pair(self.a.create_local_code(self.attendee.subject).code)
        self.now+=1600
        with self.assertRaises(IdentityError):
            client.session()

    def test_monotonic_lifetime_despite_wall_time_unchanged(self):
        code=self.a.create_local_code(self.attendee.subject)
        token=self.request("POST","android-attendee/exchange",data={"code":code.code})[1]["access_token"]
        self.tick+=1600
        self.assertEqual(self.request("GET","android-attendee/session",token=token)[0],403)
