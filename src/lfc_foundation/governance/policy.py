"""Validate the machine-readable charter invariants and repository registry."""
from __future__ import annotations

from .common import Issue, REPO_NAMES, exact_fields, issue, text, timestamp
from .reviews import validate_reviews

RULES = {
    "1": "If LFC can own it, we own it.",
    "1.1": "If it has not been built, then we adapt an existing outside item UNTIL one can be built to serve its purpose by us.",
}
APPROVALS = frozenset({"final_product", "production_deployment", "destructive_operation",
                       "financial_commitment", "live_payment", "github_actions",
                       "platform_required", "governing_rule_change"})
STATES = frozenset({"proposed", "authorized", "in_progress", "review", "verified",
                    "complete", "blocked", "failed", "deferred"})
FIELDS = {"schema_version", "rules", "repositories", "approval_required", "transaction_states",
          "routine_transaction_approval", "design_phase", "owner_reviews"}
REPO_FIELDS = {"name", "authority", "scope"}
REPO_SCOPES = {'LFC-Foundation':'upstream-only', 'LFC-Staff-System':'staff-domain',
               'LFC-Reg-System':'registration-domain', 'LFC-Website':'unified-website',
               'LFC-Windows':'staff-only', 'LFC-Android':'attendee-staff-isolated',
               'LFC-Thor-Master-Control-Panel':'owner-control-plane'}


def _same_set(value: object, expected: frozenset[str]) -> bool:
    return (isinstance(value, list) and all(isinstance(x, str) for x in value)
            and len(value) == len(expected) and set(value) == expected)


def validate_policy(value: object, issues: list[Issue]) -> None:
    root = "governance"
    if not exact_fields(value, FIELDS, issues, root):
        return
    if type(value["schema_version"]) is not int or value["schema_version"] != 1:
        issue(issues, root + ".schema_version", "SCHEMA_VERSION", "Unsupported governance schema.")
    if value["rules"] != RULES:
        issue(issues, root + ".rules", "RULE_MISMATCH", "Rules 1 and 1.1 must match the charter.")
    if not _same_set(value["approval_required"], APPROVALS):
        issue(issues, root + ".approval_required", "APPROVAL_GATES", "Required approval gates do not match charter.")
    if not _same_set(value["transaction_states"], STATES):
        issue(issues, root + ".transaction_states", "STATE_SET", "Invalid lifecycle state set.")
    if value["routine_transaction_approval"] is not False:
        issue(issues, root + ".routine_transaction_approval", "PROTOCOL", "Routine transaction approval is not required.")
    repos = value["repositories"]
    names = []
    if not isinstance(repos, list):
        issue(issues, root + ".repositories", "LIST_REQUIRED", "Expected the seven authorized repositories.")
    else:
        for i, repo in enumerate(repos):
            path = f"{root}.repositories[{i}]"
            if not exact_fields(repo, REPO_FIELDS, issues, path):
                continue
            name = repo["name"]
            if not isinstance(name, str) or name not in REPO_NAMES:
                issue(issues, path + ".name", "REPO_SCOPE", "Repository outside authorized LFC scope.")
            else:
                names.append(name)
            for f in ("authority", "scope"):
                if not text(repo[f]):
                    issue(issues, path + "." + f, "REQUIRED_TEXT", "A documented boundary is required.")
            if isinstance(name, str) and name in REPO_SCOPES and repo['scope'] != REPO_SCOPES[name]:
                issue(issues, path + '.scope', 'WINDOWS_SCOPE' if name == 'LFC-Windows' else 'REPO_BOUNDARY', 'Repository scope conflicts with the current charter.')
        if not _same_set(names, REPO_NAMES):
            issue(issues, root + ".repositories", "REPO_SET", "Require each of the seven repositories exactly once.")
    phase = value["design_phase"]
    if exact_fields(phase, {"status", "decision_ref", "approved_at"}, issues, root + ".design_phase"):
        if phase["status"] != "owner_accepted":
            issue(issues, root + ".design_phase.status", "DESIGN_STATUS", "Transaction 000 owner acceptance must be recorded.")
        if not text(phase["decision_ref"]) or not timestamp(phase["approved_at"]):
            issue(issues, root + ".design_phase", "DECISION_EVIDENCE", "Owner decision reference and UTC timestamp required.")

    validate_reviews(value['owner_reviews'], phase, issues)
