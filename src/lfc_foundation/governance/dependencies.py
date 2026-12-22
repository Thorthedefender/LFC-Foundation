"""Dependency eligibility and replacement record validation."""
from __future__ import annotations
import re

from .common import (Issue, REPO_NAMES, digest, exact_fields, https_url, identifier,
                     issue, string_list, text, timestamp)

CLASSES = frozenset({"lfc-owned", "transitional-replaceable", "essential-platform",
                     "audited-security", "regulated-infrastructure", "rejected-deferred"})
STATUSES = frozenset({"candidate", "observed", "selected", "deferred", "rejected", "retired"})
SCOPES = frozenset({"runtime", "build", "test", "platform", "development"})
FIELDS = {"id", "name", "capability", "class", "status", "scope", "owning_repo",
          "responsible_party", "source", "version", "origin", "license", "bundled",
          "selection_rationale", "alternatives", "ownership_gap", "integration_contract",
          "consumers", "compatibility", "security_maintenance", "update_policy", "review_trigger",
          "replacement", "decision_ref", "proof", "updated_at", "unresolved"}
ORIGIN_FIELDS = {"method", "value"}
LICENSE_FIELDS = {"id", "evidence", "obligations"}
REPLACEMENT_FIELDS = {"target", "acceptance_tests", "migration_plan", "rollback"}


def _enum(value: object, values: frozenset[str]) -> bool:
    return isinstance(value, str) and value in values


def _pinned_version(value: object) -> bool:
    return (text(value) and re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9._+:-]{0,119}', value) is not None
            and value.casefold() not in {'latest', 'stable', 'head', 'main', 'master', 'development', 'next', 'dev'}
            and re.search(r'(^|[.-])[xX]($|[.-])', value) is None)


def _selected_details(record: dict, issues: list[Issue], path: str) -> None:
    if record["class"] in ("regulated-infrastructure", "rejected-deferred"):
        issue(issues, path + ".class", "SELECTION_BLOCKED", "This class cannot be selected by the development registry.")
    if not https_url(record["source"]):
        issue(issues, path + ".source", "PROVENANCE", "Selected component needs a canonical HTTPS source.")
    if not _pinned_version(record['version']):
        issue(issues, path + '.version', 'EXACT_PIN', 'Exact selected version required; floating versions are not allowed.')
    for field in ("integration_contract", "compatibility", "security_maintenance", "update_policy", "proof"):
        if not text(record[field]):
            issue(issues, path + "." + field, "SELECTION_EVIDENCE", "Concrete selected-component evidence required.")
    if record["unresolved"] != []:
        issue(issues, path + ".unresolved", "UNRESOLVED_SELECTION", "Selected component cannot have unresolved obligations.")
    origin = record["origin"]
    if exact_fields(origin, ORIGIN_FIELDS, issues, path + ".origin"):
        method = origin["method"]
        valid = (method == "sha256" and digest(origin["value"])) or (
            method == "lockfile" and text(origin["value"]) and not origin["value"].startswith("/")
            and ".." not in origin["value"].split("/") and "\\" not in origin["value"]) or (
            method == "runtime-probe" and record["class"] in ("essential-platform", "audited-security")
            and record["bundled"] is False and text(origin["value"]))
        if not valid:
            issue(issues, path + ".origin", "ORIGIN_EVIDENCE", "Digest, safe lockfile or non-bundled platform/audited-tool evidence required.")
    lic = record["license"]
    if exact_fields(lic, LICENSE_FIELDS, issues, path + ".license"):
        if not text(lic["id"]) or not https_url(lic["evidence"]) or not text(lic["obligations"]):
            issue(issues, path + ".license", "LICENSE_EVIDENCE", "Known license, HTTPS evidence and obligations required.")
        elif lic["id"].casefold() in {"unlicensed", "unlicense-unknown", "conflict"}:
            issue(issues, path + ".license", "LICENSE_BLOCKED", "Unresolved or conflicting license blocks selection.")
    if record["class"] == "transitional-replaceable":
        replacement = record["replacement"]
        if exact_fields(replacement, REPLACEMENT_FIELDS, issues, path + ".replacement"):
            for f in ("target", "migration_plan", "rollback"):
                if not text(replacement[f]):
                    issue(issues, path + ".replacement." + f, "REPLACEMENT_PLAN", "Concrete replacement planning field required.")
            if not string_list(replacement["acceptance_tests"]):
                issue(issues, path + ".replacement.acceptance_tests", "REPLACEMENT_TESTS", "Replacement acceptance tests required.")
    elif not text(record["replacement"]):
        issue(issues, path + ".replacement", "EXCEPTION_RATIONALE", "Document justified class exception and reassessment.")


def validate_records(records: object, issues: list[Issue]) -> None:
    root = "dependencies.records"
    if not isinstance(records, list):
        issue(issues, root, "LIST_REQUIRED", "Expected dependency record list.")
        return
    seen: set[str] = set()
    for i, record in enumerate(records):
        path = f"{root}[{i}]"
        if not exact_fields(record, FIELDS, issues, path):
            continue
        rid = record["id"]
        if not identifier(rid):
            issue(issues, path + ".id", "RECORD_ID", "Invalid stable dependency identifier.")
        elif rid in seen:
            issue(issues, path + ".id", "DUPLICATE_ID", "Duplicate dependency identifier.")
        else:
            seen.add(rid)
        for f in ("name", "capability", "responsible_party", "selection_rationale",
                  "ownership_gap", "review_trigger", "decision_ref"):
            if not text(record[f]):
                issue(issues, path + "." + f, "REQUIRED_TEXT", "Concrete descriptive field required.")
        if not _enum(record["class"], CLASSES):
            issue(issues, path + ".class", "CLASS", "Unknown classification.")
        if not _enum(record["status"], STATUSES):
            issue(issues, path + ".status", "STATUS", "Unknown dependency status.")
        if not string_list(record["scope"]) or not set(record["scope"]) <= SCOPES:
            issue(issues, path + ".scope", "SCOPE", "Unknown or invalid use scope.")
        if not _enum(record["owning_repo"], REPO_NAMES):
            issue(issues, path + ".owning_repo", "REPO_SCOPE", "Repository outside authorized scope.")
        if not string_list(record["consumers"]) or not set(record["consumers"]) <= REPO_NAMES:
            issue(issues, path + ".consumers", "CONSUMER_SCOPE", "Authorized consumer repository names required.")
        if type(record["bundled"]) is not bool:
            issue(issues, path + ".bundled", "BOOLEAN_REQUIRED", "Expected true or false.")
        if not string_list(record["alternatives"]):
            issue(issues, path + ".alternatives", "ALTERNATIVES", "Document alternatives considered.")
        if not string_list(record["unresolved"], nonempty=False):
            issue(issues, path + ".unresolved", "UNRESOLVED", "List unresolved items explicitly.")
        if not timestamp(record["updated_at"]):
            issue(issues, path + ".updated_at", "TIMESTAMP", "Expected canonical UTC second timestamp.")
        if record["status"] == "selected":
            _selected_details(record, issues, path)
        elif record["status"] in ("candidate", "deferred", "observed"):
            if not string_list(record["unresolved"]):
                issue(issues, path + ".unresolved", "CANDIDATE_GAPS", "Unselected record must document remaining validation.")
