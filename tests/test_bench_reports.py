from datetime import datetime,timezone
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase
from unittest.mock import patch
from uuid import uuid4
import json
import sys

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/"scripts"))
from bench_update.reports import BenchReportLog,record_safely,validate_report
from export_bench_reports import export
from lfc_foundation.ecosystem.manifest import LANES
from lfc_foundation.values import encode_canonical
HOST="linux-x86_64-cpython312"

class Reports(TestCase):
    def test_timestamp_and_redaction(self):
        with TemporaryDirectory() as td:
            root=Path(td)
            clock=lambda:datetime(2026,12,23,5,50,0,123456,tzinfo=timezone.utc)
            log=BenchReportLog(root/"reports",clock=clock)
            release={"sequence":1,"release_id":str(uuid4()),"components":{k:"0.1.0-dev.57" for k in LANES}}
            row=log.append("host-updater",HOST,"rollback-verified",release)
            self.assertEqual(row["occurred_at_utc"],"2026-12-23T05:50:00.123456Z")
            self.assertEqual(row["recovery"],"known-good-restored")
            for bad in ({**row,"secret":"Bearer private"}, {**row,"result":"raw exception private"},
                        {**row,"release":{**release,"components":{k:"private" for k in LANES}}}):
                with self.assertRaises(ValueError):validate_report(bad)
            self.assertFalse(record_safely(root/"reports","host-updater",HOST,"Bearer private"))
            self.assertEqual(export(root/"reports",root/"export"),1)
            data=next((root/"export").glob("*.json")).read_bytes()
            self.assertEqual(json.loads(data),row)
            self.assertNotIn(b"private",data)
    def test_bounded_rotation_and_foreign_file_preservation(self):
        with TemporaryDirectory() as td,patch("bench_update.reports.MAX_REPORTS",3):
            root=Path(td);log=BenchReportLog(root/"reports")
            other=log.root/"other.txt";other.write_text("do not remove")
            for _ in range(5):log.append("github-cache",HOST,"source-unavailable")
            self.assertEqual(len(log._records()),3)
            self.assertEqual(other.read_text(),"do not remove")
            item=log._records()[0][2];item.unlink();item.symlink_to(other)
            self.assertFalse(record_safely(log.root,"github-cache",HOST,"verify-denied"))
            self.assertTrue(item.is_symlink())
            with self.assertRaises(ValueError):export(log.root,root/"denied")
            self.assertFalse((root/"denied").exists())
    def test_manifest_release_projection_and_no_error_propagation(self):
        with TemporaryDirectory() as td:
            root=Path(td)
            (root/"unsafe").mkdir(mode=0o755)
            self.assertFalse(record_safely(root/"unsafe","host-updater",HOST,"activated"))
