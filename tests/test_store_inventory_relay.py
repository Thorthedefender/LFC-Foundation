"""An independently reviewed relay authority must be one exact self-signed CA."""
from pathlib import Path
from tempfile import TemporaryDirectory
import sys,unittest

ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/"scripts/operator"),str(ROOT/"scripts"),str(ROOT/"src")]
from lfc_foundation.ecosystem.manifest import ReleaseError
from owner_store_inventory_relay import _cert_spki
from persistent_owner_status_relay_integration import certificate


class CertificateTests(unittest.TestCase):
    def test_single_exact_certificate_only(self):
        with TemporaryDirectory() as td:
            cert,_=certificate(Path(td),"store")
            other,_=certificate(Path(td),"other")
            raw=cert.read_bytes();second=other.read_bytes()
            self.assertNotEqual(_cert_spki(raw)[1],_cert_spki(second)[1])
            for malformed in (raw+second,b"extra\n"+raw,raw+b"extra\n",raw+raw):
                with self.subTest(length=len(malformed)),self.assertRaises(ReleaseError):
                    _cert_spki(malformed)
