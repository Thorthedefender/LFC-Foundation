"""Read-only projected TEST report history, bounded and fail-closed."""
from pathlib import Path
from tempfile import TemporaryDirectory
from datetime import datetime,timezone,timedelta
import sys,unittest

ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/"scripts"),str(ROOT/"src")]
from bench_update.report_projection import read_report_snapshot,RECENT
from bench_update.reports import BenchReportLog
from bench_update.operator_status import _locked
from lfc_foundation.ecosystem.manifest import LANES

HOST="linux-x86_64-cpython312"

class ReportProjectionTests(unittest.TestCase):
    def setUp(self):
        self.temp=TemporaryDirectory();self.addCleanup(self.temp.cleanup)
        self.root=Path(self.temp.name)
        self.cache=self.root/"cache";self.cache.mkdir(mode=0o700)
    def read(self):return read_report_snapshot(self.cache,clock=lambda:123)
    def test_empty_and_busy_and_no_side_effects(self):
        r=self.read()
        self.assertEqual(r,{"schema_version":1,"profile":"test","status":"available","observed_at":123,
                            "rows":[],"live_health_verified":False,"operations_enabled":False})
        self.assertFalse((self.cache/"reports").exists())
        log=BenchReportLog(self.cache/"reports")
        log.append("host-updater",HOST,"current")
        root=log.root;before={p.name:p.read_bytes() for p in root.iterdir()}
        with _locked(root/".report.lock"):
            self.assertEqual(self.read()["status"],"busy")
            self.assertEqual(self.read()["rows"],[])
        self.assertEqual(self.read()["status"],"available")
        self.assertEqual(before,{p.name:p.read_bytes() for p in root.iterdir()})
    def test_strict_bounded_projection_and_malformed_denial(self):
        now=datetime(2026,12,24,tzinfo=timezone.utc)
        log=BenchReportLog(self.cache/"reports",clock=lambda:now)
        release={"sequence":1,"release_id":"11111111-1111-4111-8111-111111111111",
                 "components":{lane:"0.1.0-dev.1" for lane in LANES}}
        for i in range(25):
            now+=timedelta(seconds=1);release={**release,"sequence":i+1}
            log.append("host-updater",HOST,"rollback-verified",release)
        r=self.read()
        self.assertEqual(r["status"],"available")
        self.assertEqual(len(r["rows"]),RECENT)
        self.assertEqual([row["release_sequence"] for row in r["rows"]],list(range(6,26)))
        self.assertEqual(set(r["rows"][0]),{"occurred_at_utc","component","result","code","recovery","release_sequence"})
        self.assertNotIn(str(self.root),str(r));self.assertNotIn(release["release_id"],str(r))
        broken=next(log.root.glob("report-*.json"));broken.write_bytes(b'{"private":"never show"}')
        result=self.read();self.assertEqual(result["status"],"unavailable")
        self.assertEqual(result["rows"],[]);self.assertNotIn("never show",str(result))
    def test_unsafe_missing_lock_and_symlink(self):
        root=self.cache/"reports";root.mkdir(mode=0o700)
        (root/"unexpected").write_text("hidden")
        self.assertEqual(self.read()["status"],"unavailable")
        (root/"unexpected").unlink();root.rmdir()
        other=self.root/"other";other.mkdir(mode=0o700)
        root.symlink_to(other,target_is_directory=True)
        self.assertEqual(self.read()["status"],"unavailable")
        self.assertFalse(list(other.iterdir()))

if __name__=="__main__":unittest.main()
