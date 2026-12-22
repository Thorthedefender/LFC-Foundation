"""Explicit owner review evidence, distinct from delegated transaction status."""
from __future__ import annotations

import re
from .common import Issue, REPO_NAMES, exact_fields, issue, text, timestamp

FIELDS = {"repository", "transaction", "decision", "decision_ref", "reviewed_at"}
_TXN = re.compile(r"(?:[0-9]{3})(?:\.[0-9]{2})?")


def validate_reviews(value: object, design_phase: object, issues: list[Issue]) -> None:
    root = "governance.owner_reviews"
    if not isinstance(value, list):
        issue(issues, root, "LIST_REQUIRED", "Expected explicit owner review history.")
        return
    seen: set[tuple[str, str, str]] = set()
    design_accepted = False
    for i, review in enumerate(value):
        path = f"{root}[{i}]"
        if not exact_fields(review, FIELDS, issues, path):
            continue
        repo, txn, reviewed = (review[f] for f in ("repository", "transaction", "reviewed_at"))
        if not isinstance(repo, str) or repo not in REPO_NAMES:
            issue(issues, path + ".repository", "REPO_SCOPE", "Owner review repository outside LFC scope.")
            continue
        if not isinstance(txn, str) or _TXN.fullmatch(txn) is None:
            issue(issues, path + ".transaction", "TRANSACTION_ID", "Expected canonical transaction number.")
            continue
        if not timestamp(reviewed):
            issue(issues, path + ".reviewed_at", "TIMESTAMP", "Expected canonical UTC second timestamp.")
            continue
        key = (repo, txn, reviewed)
        if key in seen:
            issue(issues, path, "DUPLICATE_REVIEW", "Duplicate owner review event.")
        seen.add(key)
        if review["decision"] not in ("accepted", "changes_requested", "reopened") or not text(review["decision_ref"]):
            issue(issues, path, "DECISION_EVIDENCE", "Explicit owner decision and reference required.")
        elif (repo == "LFC-Foundation" and txn == "000" and review["decision"] == "accepted"
              and isinstance(design_phase, dict) and reviewed == design_phase.get("approved_at")):
            design_accepted = True
    if not design_accepted:
        issue(issues, root, "DESIGN_REVIEW", "Explicit Transaction 000 acceptance evidence required.")
