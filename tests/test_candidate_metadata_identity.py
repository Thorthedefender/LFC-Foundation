"""Package metadata preflight: no package is built or signed by these tests."""
from pathlib import Path
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
from build_shared import validate_candidate_metadata, build_python, build_shared


class CandidateMetadataIdentity(unittest.TestCase):
    def test_current_committed_pair(self):
        self.assertEqual(validate_candidate_metadata(ROOT, "HEAD", Path("lfc-foundation-0.1.0-dev.67.pyz"), shared=False), "0.1.0-dev.67")
        self.assertEqual(validate_candidate_metadata(ROOT, "HEAD", Path("lfc-foundation-0.1.0-dev.67-shared.zip"), shared=True), "0.1.0-dev.67")

    def test_dev66_mismatch_denies_both_before_writing(self):
        with tempfile.TemporaryDirectory() as temp:
            for build, name in ((build_python, "lfc-foundation-0.1.0-dev.66.pyz"), (build_shared, "lfc-foundation-0.1.0-dev.66-shared.zip")):
                path = Path(temp) / name
                with self.assertRaisesRegex(ValueError, "matrix do not agree"):
                    build(ROOT, "2c26499696b7855b8f044c64beed0bd17de6d5b1", path)
                self.assertFalse(path.exists())

    def test_wrong_output_names_denied_before_writing(self):
        with tempfile.TemporaryDirectory() as temp:
            for build, name in ((build_python, "lfc-foundation-0.1.0-dev.66.pyz"), (build_shared, "lfc-foundation-0.1.0-dev.66-shared.zip")):
                path = Path(temp) / name
                with self.assertRaisesRegex(ValueError, "output name"):
                    build(ROOT, "HEAD", path)
                self.assertFalse(path.exists())
