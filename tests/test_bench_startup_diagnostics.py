from pathlib import Path
from tempfile import TemporaryDirectory
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
from native_bench.startup_diagnostics import startup_location


class StartupDiagnosticsTests(unittest.TestCase):
    def test_redacts_traceback_values(self):
        with TemporaryDirectory() as tmp:
            log = Path(tmp) / "child-log.txt"
            log.write_text('Traceback (most recent call last):\n  File "/private/SECRET/path/providers.py", line 123, in build\n    secret = SECRET_TOKEN\nTimeoutError: PRIVATE-SECRET-ADDRESS\n')
            self.assertEqual(startup_location(log), "TimeoutError at providers.py:123 (details redacted).")
            self.assertNotIn("SECRET", startup_location(log))
            self.assertEqual(startup_location(log.with_name("missing")), "No startup traceback available.")
            log.write_text("raw secret without structured frame")
            self.assertEqual(startup_location(log), "No recognized startup traceback available.")
