"""No real hardware or provider execution: assert console drives exact mock wrapper."""
from importlib.util import spec_from_file_location, module_from_spec
from pathlib import Path
from hashlib import sha256
from tempfile import TemporaryDirectory
from time import sleep
import os
import unittest

SOURCE = Path(__file__).resolve().parents[1] / "scripts/operator/pi2_console.py"
spec = spec_from_file_location("pi2_console", SOURCE)
ui = module_from_spec(spec)
spec.loader.exec_module(ui)


class ConsoleTests(unittest.TestCase):
    def test_exact_args_and_denials(self):
        with TemporaryDirectory() as temp:
            output = Path(temp) / "new"
            self.assertEqual(ui.bench_args("192.168.1.143", ["192.168.1.195", "192.168.1.65"], output),
                             ["--bind", "192.168.1.143", "--client", "192.168.1.195",
                              "--client", "192.168.1.65", "--output", str(output), "--lifetime", "900"])
            for bind, clients in (("8.8.8.8", ["192.168.1.1"]), ("192.168.1.2", ["::1"]),
                                  ("192.168.1.2", ["192.168.1.2"]), ("192.168.1.2", []),
                                  ("192.168.1.2", ["192.168.1.5", "192.168.1.5"]),
                                  ("192.168.1.2", ["192.168.1.5; touch bad"])):
                with self.subTest(bind=bind, clients=clients), self.assertRaises(ValueError):
                    ui.bench_args(bind, clients, output)
            output.mkdir()
            with self.assertRaises(ValueError):
                ui.bench_args("192.168.1.2", ["192.168.1.3"], output)

    def test_capture_child_log_after_unlink(self):
        with TemporaryDirectory() as temp:
            home = Path(temp)
            kit = home / "kit"
            kit.mkdir()
            script = kit / ui.WRAPPERS["bench"]
            script.write_text("""mkdir -p "$TMPDIR/lfc-native-bench-fixture/provider"
log="$TMPDIR/lfc-native-bench-fixture/provider/child-log.txt"
touch "$log"
sleep .25
printf 'Synthetic exception\\n' > "$log"
sleep .05
rm "$log"
exit 7
""")
            run = ui.TestRun(kit, "bench", [], home=home)
            self.assertEqual(run.process.wait(timeout=5), 7)
            self.assertIn("code 7", run.status())
            self.assertIn("Synthetic exception", run.logs())
            self.assertEqual(run.log.stat().st_mode & 0o077, 0)
            self.assertEqual(run.child_log.stat().st_mode & 0o077, 0)

    def test_diagnostic_only_and_owned_stop(self):
        with TemporaryDirectory() as temp:
            home = Path(temp)
            kit = home / "kit"
            kit.mkdir()
            (kit / ui.WRAPPERS["diagnostic"]).write_text("trap 'exit 0' INT\nwhile true; do sleep 0.1; done\n")
            with self.assertRaises(ValueError):
                ui.TestRun(kit, "other", [], home=home)
            with self.assertRaises(ValueError):
                ui.TestRun(kit, "diagnostic", ["--arbitrary"], home=home)
            run = ui.TestRun(kit, "diagnostic", [], home=home)
            sleep(.2)
            self.assertIn("running", run.status())
            self.assertIn("exited", run.stop())
            self.assertIsNotNone(run.process.poll())

    def test_terminal_escape_sanitized(self):
        with TemporaryDirectory() as tmp:
            path = Path(tmp) / "log"
            path.write_bytes(b"line\x1b[2J\x00\n")
            self.assertEqual(ui.safe_tail(path), "line?[2J?\n")

    def test_kit_checksum_exact_failed_name_and_unsafe_path(self):
        with TemporaryDirectory() as temp:
            kit=Path(temp)
            names=list(ui.WRAPPERS.values())+["START-HERE.md"]
            for n in names:(kit/n).write_bytes(b"original")
            manifest=kit/"SHA256SUMS.txt"
            good="".join(sha256((kit/n).read_bytes()).hexdigest()+"  "+n+"\n" for n in names)
            manifest.write_text(good)
            self.assertIn("Matched 3",ui.check_kit(kit))
            (kit/"START-HERE.md").write_bytes(b"changed")
            with self.assertRaisesRegex(ui.KitIntegrityError,"Checksum FAILED: START-HERE.md"):
                ui.check_kit(kit)
            (kit/"START-HERE.md").write_bytes(b"original")
            self.assertIn("Matched 3",ui.check_kit(kit))
            manifest.write_text(good+"a"*64+"  ../outside\n")
            with self.assertRaises(ui.KitIntegrityError):ui.check_kit(kit)
