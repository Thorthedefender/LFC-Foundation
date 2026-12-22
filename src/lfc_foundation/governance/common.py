"""Bounded, typed validation helpers. Issue text never echoes input values."""
from __future__ import annotations

from dataclasses import dataclass, asdict
from datetime import datetime
import re
from urllib.parse import urlsplit

REPO_NAMES = frozenset({"LFC-Foundation", "LFC-Staff-System", "LFC-Reg-System",
                        "LFC-Website", "LFC-Windows", "LFC-Android", "LFC-Thor-Master-Control-Panel"})
_STABLE_ID = re.compile(r"[a-z][a-z0-9-]{1,79}")
_SEMVER = re.compile(r"(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)"
                     r"(?:-([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?"
                     r"(?:\+([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?")
_PLACEHOLDERS = frozenset({"unknown", "tbd", "todo", "none", "noassertion", "n/a"})
_HEX256 = re.compile(r"[0-9a-f]{64}")


@dataclass(frozen=True)
class Issue:
    path: str
    code: str
    message: str

    def as_dict(self) -> dict[str, str]:
        return asdict(self)


def text(value: object) -> bool:
    return (isinstance(value, str) and 0 < len(value.strip()) <= 2000
            and value == value.strip() and value.lower() not in _PLACEHOLDERS
            and not any(ord(c) < 32 or ord(c) == 127 for c in value))


def identifier(value: object) -> bool:
    return isinstance(value, str) and _STABLE_ID.fullmatch(value) is not None


def digest(value: object) -> bool:
    return isinstance(value, str) and _HEX256.fullmatch(value) is not None


def https_url(value: object) -> bool:
    if not text(value) or any(c.isspace() for c in value):
        return False
    try:
        parsed = urlsplit(value)
        return (parsed.scheme == "https" and bool(parsed.hostname)
                and parsed.username is None and parsed.password is None
                and not parsed.query)
    except ValueError:
        return False


def timestamp(value: object) -> bool:
    if not isinstance(value, str) or len(value) != 20:
        return False
    try:
        checked = datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ")
        return checked.strftime("%Y-%m-%dT%H:%M:%SZ") == value
    except ValueError:
        return False


def semver(value: object) -> bool:
    if not isinstance(value, str) or len(value) > 120:
        return False
    match = _SEMVER.fullmatch(value)
    if not match:
        return False
    return not any(part.isdigit() and len(part) > 1 and part[0] == "0"
                   for part in (match.group(4) or "").split("."))


def string_list(value: object, *, nonempty: bool = True) -> bool:
    return (isinstance(value, list) and (bool(value) or not nonempty)
            and all(text(item) for item in value) and len(set(value)) == len(value))


def issue(issues: list[Issue], path: str, code: str, message: str) -> None:
    issues.append(Issue(path, code, message))


def exact_fields(value: object, fields: set[str], issues: list[Issue], path: str) -> bool:
    if not isinstance(value, dict):
        issue(issues, path, "OBJECT_REQUIRED", "Expected a JSON object.")
        return False
    missing = fields - set(value)
    for field in sorted(missing):
        issue(issues, f"{path}.{field}", "MISSING_FIELD", "Required field is absent.")
    if set(value) - fields:
        issue(issues, path, "UNKNOWN_FIELD", "Unexpected field present.")
    return not missing and not (set(value) - fields)
