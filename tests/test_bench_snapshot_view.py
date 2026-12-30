import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts" / "operator"))
from bench_snapshot_view import PAGES, presentation, run

NOW = 1798508000


def fixture():
    return json.loads((ROOT/"tests/fixtures/round4_bench_snapshot.json").read_text())


class ViewerTests(unittest.TestCase):
    def test_overview_rollback_does_not_infer_commit(self):
        pages = presentation(fixture(),NOW)
        self.assertEqual(tuple(pages),PAGES)
        self.assertIn("Software sequence: 8",pages["Overview"])
        self.assertIn("Highwater: 9",pages["Overview"])
        self.assertIn("Imported sequence observations agree",pages["Overview"])
        self.assertIn("rollback-verified",pages["Updater"])
        self.assertIn("Live health: not independently checked",pages["Overview"])

    def test_service_not_health(self):
        result = presentation(fixture(),NOW)["Services"]
        self.assertIn("Watcher process (reported): active",result)
        self.assertIn("Boot enabled: yes",result)
        self.assertIn("Observation time not provided",result)
        self.assertIn("Process state is not live service health",result)

    def test_old_and_future_observations(self):
        data = fixture()
        data["update"]["observed_at"] = NOW-300
        data["generation"]["observed_at"] = NOW+10
        result = presentation(data,NOW)["Overview"]
        self.assertIn("Older imported observation: 300s old",result)
        self.assertIn("ahead of this viewer clock",result)

    def test_overview_labels_each_independent_observation(self):
        result = presentation(fixture(), NOW)["Overview"]
        self.assertIn("Updater sample: Imported observation: 20s old", result)
        self.assertIn("Generation sample: Imported observation: 25s old", result)
        self.assertIn("Sample timestamps differ by 5s; not a simultaneous observation.", result)

    def test_old_matching_values_do_not_imply_fresh_pair(self):
        data = fixture()
        data["update"]["observed_at"] = NOW - 300
        result = presentation(data, NOW)["Overview"]
        self.assertIn("Imported sequence observations agree", result)
        self.assertIn("Updater sample: Older imported observation: 300s old", result)
        self.assertIn("At least one sample is older; refresh both before comparison.", result)

    def test_future_pair_reports_clock_uncertainty(self):
        data = fixture()
        data["generation"]["observed_at"] = NOW + 10
        result = presentation(data, NOW)["Overview"]
        self.assertIn("Generation sample: Observation timestamp is ahead", result)
        self.assertIn("Sample time comparison unavailable: an observation is ahead of this viewer clock.", result)

    def test_missing_pair_time_is_not_assumed_zero(self):
        data = fixture()
        del data["generation"]["observed_at"]
        result = presentation(data, NOW)["Overview"]
        self.assertIn("Generation sample: Observation time not provided", result)
        self.assertIn("Sample time comparison unavailable: observation time missing.", result)

    def test_matching_timestamps_are_separate_and_boundary_is_exact(self):
        data=fixture()
        data["update"]["observed_at"]=data["generation"]["observed_at"]=NOW-120
        result=presentation(data,NOW)["Overview"]
        self.assertIn("Sample timestamps coincide; still separate imported observations.",result)
        self.assertNotIn("At least one sample is older",result)
        data["generation"]["observed_at"]=NOW-121
        result=presentation(data,NOW)["Overview"]
        self.assertIn("Sample timestamps differ by 1s; not a simultaneous observation.",result)
        self.assertIn("At least one sample is older",result)

    def test_html_uses_same_source_labels_and_time_caveat(self):
        from bench_snapshot_view import html_report
        data = fixture()
        data["update"]["observed_at"] = NOW - 300
        result = html_report(data, NOW)
        self.assertIn("Updater sample: Older imported observation: 300s old", result)
        self.assertIn("At least one sample is older; refresh both before comparison.", result)

    def test_software_generation_difference(self):
        data = fixture()
        data["generation"]["current_sequence"] = 7
        self.assertIn("observations differ",presentation(data,NOW)["Overview"])
        self.assertIn("Current manifest: "+"a"*64,presentation(data,NOW)["Database"])
        self.assertIn("Generation anchor: "+"b"*64,presentation(data,NOW)["Database"])

    def test_recovery_not_operation(self):
        result = presentation(fixture(),NOW)["Recovery"]
        self.assertIn("Recovery generation (reported): yes",result)
        self.assertIn("Pending recovery (reported): no",result)
        self.assertIn("Recovery and activation cannot be requested",result)

    def test_unavailable_and_no_previous_figures(self):
        result = presentation({"profile":"test","update":{},"generation":{},"service":{}},NOW)
        self.assertIn("Software sequence: Unavailable",result["Overview"])
        self.assertNotIn("Software sequence: 0",result["Overview"])
        self.assertIn("Sequence comparison unavailable",result["Overview"])

    def test_only_whitelisted_data_displayed(self):
        data = fixture()
        data["update"]["note"] = "PRIVATE TEXT"
        data["generation"]["note"] = "PRIVATE TEXT"
        data["service"]["note"] = "PRIVATE TEXT"
        for result in presentation(data,NOW).values():
            self.assertNotIn("PRIVATE TEXT",result)

    def test_persistent_session_reloads_and_quits(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp)/"snapshots.json"
            data = fixture()
            path.write_text(json.dumps(data))
            seen = []
            choices = iter(("2","3","r","4","7","q"))
            def read(_prompt):
                choice = next(choices)
                if choice == "r":
                    data["service"]["process_state"] = "inactive"
                    path.write_text(json.dumps(data))
                return choice
            run(path,reader=read,output=seen.append,clock=lambda:NOW)
            output = "\n".join(seen)
            self.assertIn("UPDATER",output)
            self.assertIn("DATABASE",output)
            self.assertIn("RECOVERY",output)
            self.assertIn("Watcher process (reported): active",output)
            self.assertIn("Watcher process (reported): inactive",output)

    def test_actual_cli_and_missing_bundle(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp)/"snapshots.json"
            script = ROOT/"scripts/operator/bench_snapshot_view.py"
            missing = subprocess.run([sys.executable,str(script),str(path),"--once","Overview"],text=True,capture_output=True)
            self.assertEqual(missing.returncode,2)
            self.assertIn("Snapshot unavailable",missing.stdout)
            raw = json.dumps(fixture())
            path.write_text(raw)
            result = subprocess.run([sys.executable,str(script),str(path)],input="2\n4\nq\n",text=True,capture_output=True,check=True,timeout=4)
            self.assertIn("UPDATER",result.stdout)
            self.assertIn("DATABASE",result.stdout)
            self.assertEqual(path.read_text(),raw)

    def test_once_exit_matches_snapshot_availability(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp)/"snapshot.json"
            script = ROOT/"scripts/operator/bench_snapshot_view.py"
            for raw in ("{", json.dumps({"profile":"production"}), json.dumps([])):
                with self.subTest(raw=raw):
                    path.write_text(raw)
                    result = subprocess.run([sys.executable,str(script),str(path),"--once","Overview"],text=True,capture_output=True)
                    self.assertEqual(result.returncode,2)
                    self.assertIn("Snapshot unavailable",result.stdout)
                    self.assertEqual(path.read_text(),raw)
            raw = json.dumps(fixture())
            path.write_text(raw)
            result = subprocess.run([sys.executable,str(script),str(path),"--once","Overview"],text=True,capture_output=True)
            self.assertEqual(result.returncode,0)
            self.assertIn("Software sequence: 8",result.stdout)
            self.assertEqual(path.read_text(),raw)

    def test_persistent_session_recovers_after_unavailable_snapshot(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp)/"snapshot.json"
            choices = iter(("r","q"))
            seen = []
            def read(_prompt):
                choice = next(choices)
                if choice == "r":
                    path.write_text(json.dumps(fixture()))
                return choice
            run(path,reader=read,output=seen.append,clock=lambda:NOW)
            self.assertIn("Snapshot unavailable",seen[0])
            self.assertIn("Software sequence: 8","\n".join(seen[1:]))

    def test_duplicate_snapshot_members_rejected_by_both_output_modes(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp)/"snapshot.json"
            script = ROOT/"scripts/operator/bench_snapshot_view.py"
            original = json.dumps(fixture())
            variants = [original.replace('"profile": "test"', '"profile": "test", "profile": "test"', 1),
                        original.replace('"sequence": 8', '"sequence": 8, "sequence": 8', 1)]
            for raw in variants:
                self.assertNotEqual(raw, original)
                path.write_text(raw)
                for args in (("--once","Overview"), ("--report-html",)):
                    with self.subTest(args=args, raw=raw):
                        result = subprocess.run([sys.executable,str(script),str(path),*args],text=True,capture_output=True)
                        self.assertEqual(result.returncode,2)
                        self.assertNotIn("Software sequence: 8",result.stdout)
                        self.assertEqual(path.read_text(),raw)

    def test_interactive_duplicate_snapshot_can_refresh_to_valid(self):
        with tempfile.TemporaryDirectory() as tmp:
            path=Path(tmp)/"snapshot.json"
            original=json.dumps(fixture())
            raw=original.replace('"profile": "test"', '"profile": "test", "profile": "test"', 1)
            self.assertNotEqual(raw,original)
            path.write_text(raw)
            seen=[]
            choices=iter(("r","q"))
            def read(_prompt):
                choice=next(choices)
                if choice=="r": path.write_text(original)
                return choice
            run(path,reader=read,output=seen.append,clock=lambda:NOW)
            self.assertIn("Snapshot unavailable",seen[0])
            self.assertIn("Software sequence: 8","\n".join(seen[1:]))

    def test_explicit_non_test_bundle_not_displayed(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp)/"snapshots.json"
            data = fixture()
            data["profile"] = "production"
            path.write_text(json.dumps(data))
            seen=[]
            run(path,reader=lambda _:"q",output=seen.append,clock=lambda:NOW)
            self.assertIn("Snapshot unavailable",seen[0])


if __name__ == "__main__":
    unittest.main()
