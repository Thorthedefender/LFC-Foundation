import ssl
from pathlib import Path
import tempfile
import unittest

from lfc_foundation.security import TlsClientPolicy, TlsServerPolicy, SecurityError
from lfc_foundation.communication import HttpTransport, CommunicationError


class TlsPolicyTests(unittest.TestCase):
    def test_verified_default_tls13(self):
        context=TlsClientPolicy().context()
        self.assertEqual(context.minimum_version,ssl.TLSVersion.TLSv1_3)
        self.assertEqual(context.verify_mode,ssl.CERT_REQUIRED)
        self.assertTrue(context.check_hostname)

    def test_explicit_tls12_and_no_unsafe_fallback(self):
        context=TlsClientPolicy("1.2","Synthetic compatibility check only").context()
        self.assertEqual(context.minimum_version,ssl.TLSVersion.TLSv1_2)
        self.assertTrue(context.check_hostname)
        for policy in (TlsClientPolicy("1.2"),TlsClientPolicy("1.1","legacy"),TlsClientPolicy("1.3","unused")):
            with self.assertRaises(SecurityError):policy.context()

    def test_missing_and_untrusted_trust_file(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d)
            for p in (Path("relative.pem"),root/"missing.pem",root):
                with self.assertRaises(SecurityError):TlsClientPolicy(ca_file=p).context()
            with self.assertRaises(SecurityError):TlsServerPolicy(root/"missing.pem",root/"missing.key").context()

    def test_transport_tls_explicit_policy_and_no_cleartext(self):
        with self.assertRaises(CommunicationError):HttpTransport("http://127.0.0.1:1234",local_test=True,tls_policy=TlsClientPolicy())
        with self.assertRaises(CommunicationError):HttpTransport("https://example.invalid",tls_policy={})
