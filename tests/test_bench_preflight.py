"""Read-only hardware report classifications, including mixed ARM userspace."""
import importlib.util
from pathlib import Path
import tempfile
import unittest

spec=importlib.util.spec_from_file_location("bench_preflight",Path(__file__).resolve().parents[1]/"scripts"/"bench_preflight.py")
probe=importlib.util.module_from_spec(spec)
spec.loader.exec_module(probe)


class BenchPreflightTests(unittest.TestCase):
    def test_known_linux_userspace(self):
        candidate=probe.candidate_platform
        for machine,bits,build,multiarch,want in (
            ("x86_64",64,"linux-x86_64","x86_64-linux-gnu","linux-x86_64-cpython312"),
            ("aarch64",64,"linux-aarch64","aarch64-linux-gnu","linux-aarch64-cpython312"),
            ("armv7l",32,"linux-armv7l","arm-linux-gnueabihf","linux-armv7-cpython312"),
            ("armv8l",32,"linux-armv8l","arm-linux-gnueabihf","linux-armv7-cpython312"),
            ("aarch64",32,"linux-aarch64","arm-linux-gnueabihf","linux-armv7-cpython312"),
        ):
            with self.subTest(machine=machine,bits=bits):
                self.assertEqual(candidate("Linux",machine,"CPython",(3,12),bits,build,multiarch),want)

    def test_observed_pi2_cpython313_only(self):
        candidate=probe.candidate_platform
        self.assertEqual(candidate("Linux","armv7l","CPython",(3,13),32,
                                   "linux-armv7l","arm-linux-gnueabihf"),
                         "linux-armv7-cpython313")
        for machine,bits,build,multiarch in (
            ("x86_64",64,"linux-x86_64","x86_64-linux-gnu"),
            ("aarch64",64,"linux-aarch64","aarch64-linux-gnu"),
            ("armv7l",64,"linux-armv7l","arm-linux-gnueabihf"),
            ("armv7l",32,"linux-armv7l","arm-linux-gnueabi"),
            ("armv8l",32,"linux-armv8l","arm-linux-gnueabihf"),
            ("armv7l",32,"linux-aarch64","arm-linux-gnueabihf"),
        ):
            with self.subTest(machine=machine,bits=bits,multiarch=multiarch):
                self.assertIsNone(candidate("Linux",machine,"CPython",(3,13),bits,build,multiarch))

    def test_ambiguous_or_wrong_target_fails_closed(self):
        candidate=probe.candidate_platform
        for args in (
            ("Linux","aarch64","CPython",(3,12),32,"linux-aarch64","aarch64-linux-gnu"),
            ("Linux","aarch64","CPython",(3,12),64,"linux-aarch64","arm-linux-gnueabihf"),
            ("Linux","armv7l","CPython",(3,12),32,"linux-armv7l","arm-linux-gnueabi"),
            ("Linux","armv7l","CPython",(3,11),32,"linux-armv7l","arm-linux-gnueabihf"),
            ("Linux","armv7l","PyPy",(3,12),32,"linux-armv7l","arm-linux-gnueabihf"),
            ("Linux","armv7l","CPython",(3,12),32,"linux-armv7l",None),
            ("Darwin","aarch64","CPython",(3,12),64,"linux-aarch64","aarch64-linux-gnu"),
        ):
            with self.subTest(args=args):
                self.assertIsNone(candidate(*args))

    def test_actual_probe_no_write_or_approval(self):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory)
            result=probe.probe(root)
            self.assertEqual(list(root.iterdir()),[])
            self.assertIn(result["python_pointer_bits"],(32,64))
            self.assertIn("python_multiarch",result)
            self.assertIn("python_build_platform",result)
            self.assertEqual(set(result["libc"]),{"name","version"})
            self.assertFalse(result["actual_target_approval"])
            self.assertNotIn("hostname",result)
