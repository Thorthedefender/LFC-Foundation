from pathlib import Path
import sys
import unittest
from unittest.mock import patch

from lfc_foundation.connector.pairing_envelope import PairingEnvelope

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"scripts"))
from native_bench.pairing_qr import matrix,svg,terminal

import test_local_connector as fixtures


class EnvelopeTests(unittest.TestCase):
    def setUp(self):
        self.value=PairingEnvelope("https://192.168.1.143:54321","a"*64,"android-attendee","b"*43)
    def test_strict_exact_roundtrip_no_secret_repr(self):
        self.assertEqual(PairingEnvelope.parse(self.value.text()),self.value)
        self.assertNotIn(self.value.code,repr(self.value))
        for malformed in (
            self.value.text()+" ",self.value.text().replace("test","TEST"),"https://evil.invalid",
            self.value.text().replace("android-attendee","owner-windows"),
            self.value.text().replace("https://192.168.1.143:54321","http://192.168.1.143:54321"),
            self.value.text().replace("192.168.1.143","8.8.8.8"),
            self.value.text().replace(":54321",":054321"),
            self.value.text().replace("b"*43,"212345678"),
            self.value.text().replace('"client":','"unknown":0,"client":'),
            self.value.text().replace('"client":','"client":"android-staff","client":'),
            self.value.text().replace('"code":','"code": '),
            "LFC-PAIR-TEST-1:"+("["*300)):
            if malformed==self.value.text():continue
            with self.assertRaises(ValueError,msg="Invalid envelope accepted"):
                PairingEnvelope.parse(malformed)
    def test_private_and_loopback_origin_strict(self):
        for host in ("10.1.2.3","172.31.255.254","192.168.1.143","127.0.0.1"):
            self.assertEqual(PairingEnvelope.parse(PairingEnvelope("https://"+host+":1","0"*64,"windows-staff","x"*43).text()).client,"windows-staff")
        for origin in ("https://169.254.1.2:1","https://172.32.0.1:1","https://127.0.0.2:1","https://192.168.1.1:65536",
                       "https://192.168.1.1:1/","https://u@192.168.1.1:1","https://192.168.001.1:1"):
            with self.assertRaises(ValueError):PairingEnvelope(origin,"0"*64,"android-staff","x"*43)
    def test_renderers_no_raw_text_and_quiet_zone(self):
        rows=matrix(self.value);n=len(rows)
        self.assertLessEqual(n,85)
        self.assertTrue(all(len(r)==n for r in rows))
        self.assertTrue(all(not any(row) for row in rows[:4]+rows[-4:]))
        self.assertTrue(all(not any(row[:4]+row[-4:]) for row in rows))
        for rendered in (svg(self.value),terminal(self.value)):
            self.assertNotIn(self.value.code,rendered)
            self.assertNotIn(self.value.origin,rendered)
        self.assertIn("<svg",svg(self.value))
        self.assertNotIn("<script",svg(self.value))
        self.assertLessEqual(len(terminal(self.value).splitlines()),43)
    def test_exact_vendored_source_required(self):
        with patch("native_bench.pairing_qr.SOURCE_SHA256","0"*64):
            with self.assertRaises(ValueError):matrix(self.value)


class QrGatewayTests(unittest.TestCase):
    setUp=fixtures.ConnectorTests.setUp
    tearDown=fixtures.ConnectorTests.tearDown
    _lane=fixtures.ConnectorTests._lane
    request=fixtures.ConnectorTests.request
    def test_qr_reissue_replaces_previous_and_realm_bound(self):
        from native_bench.account_gateway import Gateway
        gateway=Gateway(self.server.origin,self.cert,"a"*64,
            {"windows-staff":self.s,"android-attendee":self.a},
            {"windows-staff":self.staff.subject,"android-attendee":self.attendee.subject},self.server)
        first=gateway.qr("android-attendee")
        self.assertNotIn(first.code,repr(first))
        second=PairingEnvelope.parse(gateway.qr("android-attendee").text())
        self.assertEqual(self.request("POST","android-attendee/exchange",data={"code":first.code})[0],403)
        self.assertEqual(self.request("POST","windows-staff/exchange",data={"code":second.code})[0],403)
        status,body=self.request("POST","android-attendee/exchange",data={"code":second.code})
        self.assertEqual(status,200)
        self.assertEqual(body["actor_id"],self.attendee.actor)
        self.assertEqual(self.request("POST","android-attendee/exchange",data={"code":second.code})[0],403)
        with self.assertRaises(ValueError):gateway.qr("owner-windows")
    def test_qr_invalidates_manual_and_expires(self):
        from native_bench.account_gateway import Gateway
        gateway=Gateway(self.server.origin,self.cert,"a"*64,{"android-attendee":self.a},{"android-attendee":self.attendee.subject},self.server)
        manual=gateway.code("android-attendee",manual=True)
        qr=gateway.qr("android-attendee")
        self.assertEqual(self.request("POST","android-attendee/exchange",data={"code":manual})[0],403)
        self.tick += 120
        self.assertEqual(self.request("POST","android-attendee/exchange",data={"code":qr.code})[0],403)
