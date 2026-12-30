"""Offline checks for the specific package review witness."""
import argparse
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from round4_tower_package_review import PINS, compare, read_exact, digest


def verify(paths):
    result = compare(paths)
    class Review(unittest.TestCase):
        def test_all_recorded_contract_hashes_match(self):
            self.assertEqual(len(result["contracts"]), 11)
            self.assertTrue(all(r["recorded_digest_matches_owner"] for r in result["contracts"]))

        def test_distinguish_older_packaged_copy(self):
            self.assertEqual([r["contract"] for r in result["contracts"] if not r["packaged_copy_matches"]],
                             ["staff-console-v1.json"])

        def test_actual_provider_identity_mismatches(self):
            self.assertEqual(len(result["provider_records"]), 5)
            self.assertTrue(all(not r["artifact_matches"] and r["recorded_version"] != r["candidate_version"]
                                for r in result["provider_records"]))
            self.assertFalse(result["candidate_admitted"])

        def test_summary_and_foundation_metadata_separate(self):
            self.assertEqual(len(result["summary_version_comparisons"]), 2)
            self.assertTrue(all(r["equal_except_provider_version"] and r["recorded_version"] != r["candidate_version"]
                                for r in result["summary_version_comparisons"]))
            self.assertEqual(len(result["foundation_records"]), 4)
            self.assertTrue(all(r["core_matches"] and r["shared_matches"] for r in result["foundation_records"]))

        def test_missing_inventory_denied(self):
            with self.assertRaises(ValueError):
                compare({k: v for k, v in paths.items() if k != "staff"})

        def test_same_size_changed_file_and_symlink_denied(self):
            with TemporaryDirectory() as tmp:
                p = Path(tmp) / "archive"
                b = b"example"
                p.write_bytes(b)
                pin = (len(b), digest(b))
                self.assertEqual(read_exact(p, pin), b)
                link = Path(tmp) / "link"
                link.symlink_to(p)
                with self.assertRaises(ValueError):
                    read_exact(link, pin)
                p.write_bytes(b"examplE")
                with self.assertRaises(ValueError):
                    read_exact(p, pin)

    suite = unittest.defaultTestLoader.loadTestsFromTestCase(Review)
    return unittest.TextTestRunner(verbosity=2).run(suite).wasSuccessful()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for name in PINS:
        parser.add_argument("--" + name, required=True, type=Path)
    raise SystemExit(0 if verify(vars(parser.parse_args())) else 1)
