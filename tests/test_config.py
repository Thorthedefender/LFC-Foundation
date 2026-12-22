from pathlib import Path
import tempfile
import unittest

from lfc_foundation.config import Config, ConfigError, MAX_CONFIG_BYTES, load_config, validate_config


class ConfigTests(unittest.TestCase):
    def test_default(self):
        self.assertEqual(load_config(), Config())

    def test_valid_local_and_test(self):
        for profile in ("local", "test"):
            with self.subTest(profile=profile):
                self.assertEqual(validate_config({"schema_version": 1, "profile": profile, "log_level": "WARN"}).profile, profile)

    def test_reject_unknown_and_missing(self):
        for item in ({"schema_version": 1}, {"schema_version": 1, "profile": "local", "log_level": "INFO", "secret": "synthetic"}):
            with self.subTest(item=item):
                with self.assertRaises(ConfigError):
                    validate_config(item)

    def test_reject_invalid_types_and_values(self):
        for values in (
            {"schema_version": True, "profile": "local", "log_level": "INFO"},
            {"schema_version": 2, "profile": "local", "log_level": "INFO"},
            {"schema_version": 1, "profile": "production", "log_level": "INFO"},
            {"schema_version": 1, "profile": [], "log_level": "INFO"},
            {"schema_version": 1, "profile": "local", "log_level": None},
            {"schema_version": 1, "profile": "local", "log_level": "TRACE"},
            None,
        ):
            with self.subTest(values=values):
                with self.assertRaises(ConfigError):
                    validate_config(values)

    def test_reading_valid_file(self):
        with tempfile.TemporaryDirectory() as temp:
            p = Path(temp) / "config.json"
            p.write_text('{"schema_version":1,"profile":"test","log_level":"DEBUG"}', encoding="utf-8")
            self.assertEqual(load_config(p), Config(profile="test", log_level="DEBUG"))

    def test_bad_json_duplicate_oversized_and_nonfinite(self):
        samples = [
            b'{"schema_version":1,"schema_version":1,"profile":"local","log_level":"INFO"}',
            b'{"schema_version":NaN,"profile":"local","log_level":"INFO"}',
            b'{not-json}', b'\xff', b'a' * (MAX_CONFIG_BYTES + 1),
        ]
        with tempfile.TemporaryDirectory() as temp:
            p = Path(temp) / "config.json"
            for raw in samples:
                with self.subTest(length=len(raw)):
                    p.write_bytes(raw)
                    with self.assertRaises(ConfigError):
                        load_config(p)

    def test_missing_file(self):
        with tempfile.TemporaryDirectory() as temp:
            with self.assertRaises(ConfigError):
                load_config(Path(temp) / "missing.json")
