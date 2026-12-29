"""Printable offline report from the actual explicitly selected TEST bundle."""
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from html.parser import HTMLParser
from html import escape
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts/operator"))
from bench_snapshot_view import PAGES, html_report, presentation

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts/operator/bench_snapshot_view.py"
FIXTURE = ROOT / "tests/fixtures/round4_bench_snapshot.json"
NOW = 1798508000

class Page(HTMLParser):
    def __init__(self, value):
        super().__init__()
        self.tags = []
        self.feed(value)

    def handle_starttag(self, tag, attrs):
        self.tags.append((tag, dict(attrs)))

class HtmlReport(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.path = Path(tmp.name) / "snapshot.json"
        self.data = json.loads(FIXTURE.read_text())

    def report(self, data=None, *args):
        self.path.write_text(json.dumps(self.data if data is None else data))
        before = self.path.read_bytes()
        result = subprocess.run([sys.executable, str(SCRIPT), str(self.path),
                                 "--report-html", *args], capture_output=True,
                                text=True, timeout=5)
        self.assertEqual(self.path.read_bytes(), before)
        return result

    def test_all_seven_sections_and_navigation(self):
        result = self.report()
        self.assertEqual(result.returncode, 0, result.stderr)
        tags = Page(result.stdout).tags
        expected = ["overview", "updater", "services", "database", "devices", "logs", "recovery"]
        self.assertEqual([a["id"] for t,a in tags if t == "section"], expected)
        self.assertEqual([a["href"] for t,a in tags if t == "a"], ["#"+x for x in expected])

    def test_static_report_labels_time_and_no_live_status(self):
        result = self.report()
        self.assertEqual(result.returncode, 0)
        self.assertIn("Static offline TEST report", result.stdout)
        self.assertRegex(result.stdout, r"Rendered at \d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\+00:00")
        self.assertIn("Observation ages are frozen at render time", result.stdout)
        self.assertIn("Process state is not live service health", result.stdout)
        self.assertIn("Highwater is not a claim that a release committed", result.stdout)
        self.assertIn("Software sequence: 8", result.stdout)
        self.assertIn("Highwater: 9", result.stdout)

    def test_missing_lanes_remain_unavailable(self):
        result = self.report({"profile":"test","update":{},"generation":{},"service":{}})
        self.assertEqual(result.returncode, 0)
        self.assertIn("Software sequence: Unavailable", result.stdout)
        self.assertIn("Sequence comparison unavailable", result.stdout)
        self.assertNotIn("Software sequence: 0", result.stdout)

    def test_ignores_unknown_content_and_has_no_active_elements(self):
        self.data["update"]["note"] = "<script>PRIVATE_FIXTURE</script>"
        self.data["generation"]["private_path"] = "PRIVATE_FIXTURE"
        self.data["update"]["journal"]["current"]["components"] = {"unknown": "PRIVATE_FIXTURE"}
        result = self.report()
        self.assertEqual(result.returncode, 0)
        self.assertNotIn("PRIVATE_FIXTURE", result.stdout)
        self.assertNotIn("http://", result.stdout)
        self.assertNotIn("https://", result.stdout)
        tags = Page(result.stdout).tags
        self.assertFalse(any(t in {"script","iframe","form","img","link","object","embed"} for t,a in tags))
        self.assertFalse(any(k.startswith("on") or k == "src" for t,a in tags for k in a))

    def test_invalid_bundle_has_no_report(self):
        self.data["profile"] = "production"
        result = self.report()
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(result.stdout, "")
        self.assertIn("Snapshot unavailable", result.stderr)

    def test_every_projected_line_retained_at_same_render_time(self):
        report = html_report(self.data, NOW)
        for page in PAGES:
            for line in presentation(self.data, NOW)[page].splitlines()[4:]:
                self.assertIn("<li>" + escape(line) + "</li>", report)
        self.assertIn("Older imported observation", html_report(self.data, NOW+3600))

    def test_mutually_exclusive_output_modes(self):
        result = self.report(None, "--once", "Overview")
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(result.stdout, "")

if __name__ == "__main__":
    unittest.main()
