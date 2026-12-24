"""Minimal historical TEST recovery report and independent current/receipt pins."""
from contextlib import nullcontext
from hashlib import sha256
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
from unittest.mock import patch
import json,sys,unittest

ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/"src"),str(ROOT/"scripts"),str(ROOT/"scripts/operator")]
from lfc_foundation.ecosystem.manifest import ReleaseError
from lfc_foundation.values import decode_canonical,encode_canonical
import database_lab_recovery_report as report

def digest(raw):return sha256(raw).hexdigest()

class HistoricalReportTests(unittest.TestCase):
    def setUp(self):
        self.temp=TemporaryDirectory();self.addCleanup(self.temp.cleanup)
        self.root=Path(self.temp.name)
        self.holder=self.root/"bench";self.holder.mkdir()
        self.profile_path=self.holder/"profile.json"
        self.profile_path.write_bytes(b"profile")
        self.pub=self.holder/"pub";self.pub.write_bytes(b"a"*32)
        self.profile_sha=digest(b"profile");self.host_sha=digest(b"marker");self.current="1"*64
        self.profile=SimpleNamespace(baseline=self.holder/"base",trusted=self.pub,trusted_sha=digest(self.pub.read_bytes()),
                                     cert=self.holder/"cert",key=self.holder/"key")
        self.host=self.holder/"host";self.cache=self.holder/"cache";self.host.mkdir();self.cache.mkdir()
        self.lab=self.root/"lab";self.lab.mkdir(mode=0o700)
        self.proof=self.root/"proof";self.proof.mkdir(mode=0o700)
        self.key=self.root/"backup-key"
        self.key.write_bytes(b"not read in mocked verifier");self.key.chmod(0o600)
        self.out=self.root/"report.json"
        self.state={"current":"release"};self.manifest={"sequence":6}
        self.journal=SimpleNamespace(_existing=lambda _:("release",self.manifest))
        self.now=1798140000
        self.verified={"schema_version":1,"profile":"test","status":"verified-existing-independent-test-recovery",
                       "observed_at":self.now,"read_only":True,"active_generation_changes":False,
                       "operations_enabled":False,"production_authorized":False,
                       "stores":{n:{"owner":owner,"service_version":"0.1.0-dev.1","backup_age_seconds":i,
                                    "encrypted_snapshot_verified":True,"isolated_restore_content_verified":True}
                                 for i,(n,owner) in enumerate(report.OWNERS.items(),1)}}
        mocks={
            "_profile":lambda *a:(self.profile_path,self.profile,self.pub.read_bytes(),self.holder,self.host,self.cache,b"marker"),
            "_current":lambda *a:(self.journal,"release",self.manifest,self.state),
            "_locked":lambda *a:nullcontext(),
            "private_read":lambda root,name,limit:b"marker" if name=="host-binding.json" else b"state",
            "profile_digest":lambda p:self.profile_sha,
            "verify_recovery":lambda *a,**k:self.verified,
        }
        # Actual exact report/key-free read uses actual _exact for public key and output bytes.
        for name,func in mocks.items():
            pm=patch.object(report,name,side_effect=func);pm.start();self.addCleanup(pm.stop)

    def export(self,**kwargs):
        return report.export(self.profile_path,self.profile_sha,self.host_sha,self.current,"a"*64,"b"*64,self.lab,
                             key_path=self.key,key_sha="c"*64,proof_dir=self.proof,proof_sha="d"*64,output=kwargs.pop("output",self.out),
                             clock=lambda:self.now,**kwargs)
    def read(self,pin,**kwargs):
        return report.read(self.profile_path,self.profile_sha,self.host_sha,kwargs.pop("current",self.current),kwargs.pop("path",self.out),pin,
                           clock=lambda:kwargs.pop("now",self.now+30))

    def test_export_historical_pin_no_key_access_on_read(self):
        r=self.export();pin=r["report_sha256"];raw=self.out.read_bytes()
        self.assertEqual(pin,digest(raw));self.assertEqual(self.out.stat().st_mode&0o777,0o600)
        self.key.unlink()
        report.verify_recovery.reset_mock()
        result=self.read(pin)
        report.verify_recovery.assert_not_called()
        self.assertTrue(result["historical_only"]);self.assertFalse(result["live_proof_rechecked"])
        self.assertFalse(result["active_store_backup_verified"])
        self.assertEqual(result["report_age_seconds"],30)
        self.assertEqual(result["stores"]["staff"]["backup_age_seconds"],31)
        self.assertEqual(result["stores"]["staff"]["backup_age_at_verification_seconds"],1)
        for value in (str(self.key),str(self.lab),str(self.proof),"a"*64,"b"*64,"c"*64,"d"*64):
            self.assertNotIn(value,raw.decode());self.assertNotIn(value,json.dumps(result))
        self.assertEqual(raw,self.out.read_bytes())

    def test_wrong_pin_or_changed_manifest_sequence_or_clock_denied(self):
        r=self.export();pin=r["report_sha256"]
        for args in ({"current":"9"*64},{"now":self.now-1}):
            with self.subTest(args=args),self.assertRaises(ReleaseError):self.read(pin,**args)
        with self.assertRaises(ReleaseError):self.read("0"*64)
        self.manifest["sequence"]=7
        with self.assertRaises(ReleaseError):self.read(pin)

    def test_no_overwrite_overlap_symlink_or_insecure_mode(self):
        self.export();raw=self.out.read_bytes()
        for path in (self.out,self.proof/"report.json",self.lab/"report.json",self.holder/"report.json"):
            with self.subTest(path=path),self.assertRaises(ReleaseError):self.export(output=path)
        self.assertEqual(raw,self.out.read_bytes())
        link=self.root/"alias";link.symlink_to(self.out)
        with self.assertRaises(ReleaseError):self.read(digest(raw),path=link)
        self.out.chmod(0o644)
        with self.assertRaises(ReleaseError):self.read(digest(raw))

    def test_exact_pin_does_not_make_invalid_record_authoritative(self):
        self.export();record=decode_canonical(self.out.read_bytes())
        for key,value in (("live_proof_rechecked",True),("operations_enabled",True),("observed_at",self.now+31),("status","ready")):
            changed=dict(record);changed[key]=value;raw=encode_canonical(changed);self.out.write_bytes(raw)
            with self.subTest(key=key),self.assertRaises(ReleaseError):self.read(digest(raw))
        record["stores"]["staff"]["backup_created_at"]=self.now+1
        raw=encode_canonical(record);self.out.write_bytes(raw)
        with self.assertRaises(ReleaseError):self.read(digest(raw))

    def test_bad_fresh_verifier_result_no_export(self):
        self.verified["stores"]["staff"]["encrypted_snapshot_verified"]=False
        with self.assertRaises(ReleaseError):self.export()
        self.assertFalse(self.out.exists())

    def test_busy_host_denies(self):
        r=self.export();report._locked.side_effect=BlockingIOError
        with self.assertRaises(ReleaseError):self.read(r["report_sha256"])
