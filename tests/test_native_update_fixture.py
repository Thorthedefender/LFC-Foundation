"""Public-only fixture config generation is explicit and fixed to app lanes."""
import importlib.util,json,tempfile,unittest
from pathlib import Path
spec=importlib.util.spec_from_file_location("fixture",Path(__file__).resolve().parents[1]/"native/update_fixture.py")
fixture=importlib.util.module_from_spec(spec);spec.loader.exec_module(fixture)
class FixtureTests(unittest.TestCase):
    def test_no_default_channel(self):
        self.assertIn("return false",fixture.java_source(None,"lfc.android","attendee-staff-android"))
        self.assertIn("No approved test update channel",fixture.cpp_source(None,"staff-windows"))
        self.assertIn("lfc_fixture_update_stage",fixture.cpp_source(None,"staff-windows"))
        with self.assertRaises(ValueError):fixture.java_source(None,"lfc.android","owner-android")
    def test_strict_public_fields_and_fixed_lane(self):
        with tempfile.TemporaryDirectory() as temp:
            root=Path(temp);cert=root/"cert.pem";cert.write_text("-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n")
            data={"origin":"https://127.0.0.1:7777","channel":"development-test","host_platform":"linux-x86_64-cpython312","host_key_id":"a"*64,
                  "p256_public_point":"04"+"b"*128,"baseline_version":"0.1.0-dev.4","baseline_sha256":"c"*64,"minimum_sequence":1,"test_ca_file":str(cert)}
            path=root/"config.json"
            def write(change):path.write_text(json.dumps(data|change))
            write({})
            java=fixture.java_source(path,"lfc.owner.android","owner-android")
            native=fixture.cpp_source(path,"staff-windows")
            self.assertIn("owner-android",java);self.assertNotIn("attendee-staff-android",java)
            self.assertIn("stage_p256_offer",native);self.assertIn("staff-windows",native);self.assertNotIn("owner-windows",native)
            self.assertIn("Test fixture baseline",java);self.assertIn("Test fixture baseline",native)
            self.assertNotIn(str(cert),java+native)
            for change in ({"origin":"https://example.com"},{"channel":"production"},{"p256_public_point":"secret"},{"minimum_sequence":True},
                           {"baseline_sha256":"not-a-digest"},{"private_key":"do-not-embed"}):
                write(change)
                with self.assertRaises(ValueError):fixture.load(path)
            write({});cert.write_text("-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n")
            with self.assertRaises(ValueError):fixture.load(path)
