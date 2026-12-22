"""Validate explicit compatibility edges without implicit version promotion."""
from __future__ import annotations

from .common import Issue, REPO_NAMES, exact_fields, issue, semver, string_list, text, timestamp

FIELDS = {"provider", "consumer", "contract", "provider_version", "consumer_version",
          "allowed_provider_versions", "required_capabilities", "available_capabilities",
          "status", "proof", "updated_at"}


def validate_edges(edges: object, issues: list[Issue]) -> None:
    root = "dependencies.compatibility"
    if not isinstance(edges, list):
        issue(issues, root, "LIST_REQUIRED", "Expected compatibility edge list.")
        return
    seen: set[tuple[str, str, str, str, str]] = set()
    for i, edge in enumerate(edges):
        path = f"{root}[{i}]"
        if not exact_fields(edge, FIELDS, issues, path):
            continue
        provider, consumer, contract = (edge[f] for f in ("provider", "consumer", "contract"))
        valid_repos = all(isinstance(x, str) and x in REPO_NAMES for x in (provider, consumer))
        if not valid_repos or provider == consumer:
            issue(issues, path, "EDGE_REPOS", "Expected distinct authorized provider and consumer repositories.")
        if not text(contract):
            issue(issues, path + ".contract", "REQUIRED_TEXT", "Contract identifier required.")
        if valid_repos and text(contract):
            pv = edge['provider_version'] if semver(edge['provider_version']) else ''
            cv = edge['consumer_version'] if semver(edge['consumer_version']) else ''
            key = (provider, consumer, contract, pv, cv)
            if key in seen:
                issue(issues, path, "DUPLICATE_EDGE", "Duplicate compatibility edge.")
            else:
                seen.add(key)
        status = edge["status"]
        if status not in ("planned", "verified", "blocked", "deprecated"):
            issue(issues, path + ".status", "STATUS", "Unknown compatibility status.")
        allows = edge["allowed_provider_versions"]
        if not string_list(allows, nonempty=False) or not all(semver(x) for x in allows):
            issue(issues, path + ".allowed_provider_versions", "VERSION_LIST", "Expected unique exact semantic versions.")
        for f in ("required_capabilities", "available_capabilities"):
            if not string_list(edge[f], nonempty=False):
                issue(issues, path + "." + f, "CAPABILITY_LIST", "Expected unique capability strings.")
        if not timestamp(edge["updated_at"]):
            issue(issues, path + ".updated_at", "TIMESTAMP", "Expected canonical UTC second timestamp.")
        if status == "verified":
            pv, cv = edge["provider_version"], edge["consumer_version"]
            if not semver(pv) or not semver(cv):
                issue(issues, path, "EXACT_VERSION", "Verified edge needs provider and consumer exact versions.")
            if not isinstance(allows, list) or pv not in allows:
                issue(issues, path, "VERSION_INCOMPATIBLE", "Provider version not in explicitly tested versions.")
            required, available = edge["required_capabilities"], edge["available_capabilities"]
            if not string_list(required, nonempty=False) or not string_list(available, nonempty=False) or not set(required) <= set(available):
                issue(issues, path, "CAPABILITY_MISMATCH", "Provider lacks required capabilities.")
            if not text(edge["proof"]):
                issue(issues, path + ".proof", "COMPATIBILITY_EVIDENCE", "Exact verification evidence required.")
