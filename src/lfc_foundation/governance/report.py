"""Combine the policy, inventory and compatibility validators."""
from .common import Issue, exact_fields, issue
from .policy import validate_policy
from .dependencies import validate_records
from .compatibility import validate_edges


def validate_inventory(governance: object, dependencies: object) -> dict:
    issues: list[Issue] = []
    validate_policy(governance, issues)
    if exact_fields(dependencies, {"schema_version", "records", "compatibility"}, issues, "dependencies"):
        if type(dependencies["schema_version"]) is not int or dependencies["schema_version"] != 1:
            issue(issues, "dependencies.schema_version", "SCHEMA_VERSION", "Unsupported dependency schema.")
        validate_records(dependencies["records"], issues)
        validate_edges(dependencies["compatibility"], issues)
    return {"ok": not issues, "issue_count": len(issues),
            "issues": [entry.as_dict() for entry in issues]}
