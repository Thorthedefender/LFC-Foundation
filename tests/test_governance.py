from copy import deepcopy
import json
from pathlib import Path
import unittest

from lfc_foundation.governance import validate_inventory
from lfc_foundation.governance.common import semver

ROOT = Path(__file__).resolve().parents[1]


class GovernanceTests(unittest.TestCase):
    def setUp(self):
        self.policy = json.loads((ROOT / "registry" / "governance.json").read_text(encoding="utf-8"))
        self.inventory = json.loads((ROOT / "registry" / "dependencies.json").read_text(encoding="utf-8"))

    def codes(self):
        result = validate_inventory(self.policy, self.inventory)
        self.assertEqual(result["issue_count"], len(result["issues"]))
        self.assertEqual(result["ok"], not result["issues"])
        return {item["code"] for item in result["issues"]}

    def test_current_registry(self):
        self.assertEqual(self.codes(), set())

    def test_rule_and_approval_gate_tamper(self):
        self.policy["rules"]["1"] = "modified"
        self.policy["approval_required"].remove("github_actions")
        self.policy["routine_transaction_approval"] = True
        self.assertTrue({"RULE_MISMATCH", "APPROVAL_GATES", "PROTOCOL"} <= self.codes())

    def test_scope_and_owner_acceptance(self):
        self.policy["repositories"][-1]["name"] = "outside-repo"
        next(repo for repo in self.policy["repositories"] if repo["name"]=="LFC-Windows")["scope"] = "attendee"
        self.policy["design_phase"]["status"] = "unconfirmed"
        self.assertTrue({"REPO_SCOPE", "REPO_SET", "WINDOWS_SCOPE", "DESIGN_STATUS"} <= self.codes())

    def test_owner_review_history(self):
        self.policy['owner_reviews'].append(deepcopy(self.policy['owner_reviews'][1]))
        self.assertIn('DUPLICATE_REVIEW', self.codes())
        self.policy['owner_reviews'] = [self.policy['owner_reviews'][1]]
        self.assertIn('DESIGN_REVIEW', self.codes())

    def test_individual_reviews_not_required(self):
        self.policy['owner_reviews'] = [self.policy['owner_reviews'][0]]
        self.assertEqual(self.codes(), set())

    def test_unified_website_and_android_scope(self):
        self.policy['repositories'][3]['scope'] = 'two-websites'
        self.policy['repositories'][5]['scope'] = 'ungated-staff'
        self.policy['repositories'][6]['scope'] = 'staff-only'
        self.assertIn('REPO_BOUNDARY', self.codes())

    def test_missing_required_fields_and_duplicate_ids(self):
        self.inventory["records"].append(deepcopy(self.inventory["records"][0]))
        self.inventory["records"][1].pop("responsible_party")
        self.assertTrue({"MISSING_FIELD", "DUPLICATE_ID"} <= self.codes())

    def test_unresolved_license_and_floating_version(self):
        record = self.inventory["records"][0]
        record["version"] = "latest"
        record["license"]["id"] = "NOASSERTION"
        record["license"]["evidence"] = "http://unverified.invalid"
        record["unresolved"] = ["license not established"]
        self.assertTrue({"LICENSE_EVIDENCE", "EXACT_PIN", "UNRESOLVED_SELECTION"} <= self.codes())

    def test_missing_provenance_and_owner(self):
        record = self.inventory["records"][0]
        record["source"] = None
        record["responsible_party"] = ""
        record["origin"]["method"] = "unverified"
        self.assertTrue({"PROVENANCE", "REQUIRED_TEXT", "ORIGIN_EVIDENCE"} <= self.codes())

    def test_runtime_probe_does_not_cover_bundled_artifacts(self):
        self.inventory["records"][0]["bundled"] = True
        self.assertIn("ORIGIN_EVIDENCE", self.codes())

    def test_replaceable_dependency_requires_replacement_plan(self):
        record = self.inventory["records"][0]
        record["class"] = "transitional-replaceable"
        record["origin"] = {"method": "sha256", "value": "a" * 64}
        record["replacement"] = {"target": "Owned adapter", "acceptance_tests": [],
                                 "migration_plan": "Staged migration", "rollback": ""}
        self.assertTrue({"REPLACEMENT_TESTS", "REPLACEMENT_PLAN"} <= self.codes())
        record["replacement"]["rollback"] = "Restore prior compatible release"
        record["replacement"]["acceptance_tests"] = ["Adapter contract and rollback"]
        self.assertEqual(self.codes(), set())

    def test_candidate_needs_explicit_gaps(self):
        record = next(row for row in self.inventory["records"] if row["status"] in {"observed", "deferred", "candidate"})
        record["unresolved"] = []
        self.assertIn("CANDIDATE_GAPS", self.codes())

    def test_regulated_infrastructure_cannot_be_selected(self):
        self.inventory["records"][0]["class"] = "regulated-infrastructure"
        self.assertIn("SELECTION_BLOCKED", self.codes())

    def test_wrong_scope_and_timestamp(self):
        rec = self.inventory["records"][0]
        rec["consumers"] = ["Other"]
        rec["scope"] = ["unknown"]
        rec["updated_at"] = "2026-19-22T06:00:00Z"
        self.assertTrue({"CONSUMER_SCOPE", "SCOPE", "TIMESTAMP"} <= self.codes())

    def test_verified_compatibility_requires_exact_pin_and_capability(self):
        edge = {"provider":"LFC-Foundation","consumer":"LFC-Staff-System","contract":"synthetic contract",
                "provider_version":"0.1.0-dev.2","consumer_version":"0.1.0",
                "allowed_provider_versions":["0.1.0-dev.2"],"required_capabilities":["fixture-id"],
                "available_capabilities":["fixture-id"],"status":"verified","proof":"Synthetic validator test",
                "updated_at":"2026-12-22T06:45:17Z"}
        self.inventory["compatibility"] = [edge]
        self.assertEqual(self.codes(), set())
        edge["provider_version"] = "0.2.0"
        edge["available_capabilities"] = []
        edge["proof"] = ""
        self.assertTrue({"VERSION_INCOMPATIBLE", "CAPABILITY_MISMATCH", "COMPATIBILITY_EVIDENCE"} <= self.codes())

    def test_compatibility_history_preserves_distinct_versions(self):
        edge = {'provider':'LFC-Foundation','consumer':'LFC-Reg-System','contract':'fixture',
                'provider_version':'0.1.0','consumer_version':'0.1.0','allowed_provider_versions':['0.1.0'],
                'required_capabilities':[],'available_capabilities':[],'status':'verified','proof':'Fixture',
                'updated_at':'2026-12-22T06:45:17Z'}
        other = deepcopy(edge)
        other['consumer_version'] = '0.1.1'
        self.inventory['compatibility'] = [edge, other]
        self.assertEqual(self.codes(), set())
        self.inventory['compatibility'].append(deepcopy(edge))
        self.assertIn('DUPLICATE_EDGE', self.codes())

    def test_bad_version_grammar(self):
        for value in ("01.2.3", "1.2", "1.2.3-01", "1.2.3-", "1.2.3+"):
            with self.subTest(value=value): self.assertFalse(semver(value))
        for value in ("1.2.3", "0.1.0-dev.2", "1.2.3+meta"):
            with self.subTest(value=value): self.assertTrue(semver(value))

    def test_malformed_structures_no_raw_values(self):
        self.inventory["records"][0]["source"] = ["SYNTHETIC-DO-NOT-LOG"]
        self.inventory["records"][0]["scope"] = [{"secret": "SYNTHETIC-DO-NOT-LOG"}]
        self.inventory["compatibility"] = [{"unknown": "SYNTHETIC-DO-NOT-LOG"}]
        result = validate_inventory(self.policy, self.inventory)
        self.assertFalse(result["ok"])
        self.assertNotIn("SYNTHETIC-DO-NOT-LOG", json.dumps(result))
