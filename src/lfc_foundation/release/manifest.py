"""Exact pinned development candidate manifest, canonical JSON v1."""
from __future__ import annotations
import re
from pathlib import Path
from .artifacts import describe, ReleaseError, MAX_ARTIFACT
from ..values import encode_canonical, decode_canonical

_COMPONENT = "lfc-foundation"
_VERSION = re.compile(r"0\.1\.0-dev\.(?:0|[1-9][0-9]{0,5})")
_SHA = re.compile(r"[0-9a-f]{64}")
_COMMIT = re.compile(r"[0-9a-f]{40}")


def _matches(pattern, value) -> bool:
    return type(value) is str and pattern.fullmatch(value) is not None


def artifact_names(version: str) -> tuple[str, ...]:
    if not _matches(_VERSION, version):
        raise ReleaseError("Expected exact Foundation development version.")
    return (f"{_COMPONENT}-{version}.pyz", f"{_COMPONENT}-{version}-shared.zip")


def _validate(data: dict) -> dict:
    fields = {"schema_version", "component", "profile", "status", "version", "source_commit",
              "dependencies_sha256", "compatibility_sha256", "artifacts"}
    if type(data) is not dict or set(data) != fields:
        raise ReleaseError("Invalid manifest fields.")
    if (type(data["schema_version"]) is not int or data["schema_version"] != 1 or
            data["component"] != _COMPONENT or data["profile"] != "test" or
            data["status"] != "development-candidate" or
            not _matches(_COMMIT, data["source_commit"]) or
            not _matches(_SHA, data["dependencies_sha256"]) or
            not _matches(_SHA, data["compatibility_sha256"])):
        raise ReleaseError("Invalid manifest context.")
    names = artifact_names(data["version"])
    artifacts = data["artifacts"]
    if type(artifacts) is not list or len(artifacts) != len(names):
        raise ReleaseError("Invalid artifact set.")
    for artifact, expected in zip(artifacts, names, strict=True):
        if (type(artifact) is not dict or set(artifact) != {"name", "size", "sha256"} or
                artifact["name"] != expected or type(artifact["size"]) is not int or
                not 0 < artifact["size"] <= MAX_ARTIFACT or not _matches(_SHA, artifact["sha256"])):
            raise ReleaseError("Invalid artifact metadata.")
    return data


def build_manifest(root: Path, *, version: str, source_commit: str,
                   dependencies_sha256: str, compatibility_sha256: str, profile: str) -> bytes:
    if profile != "test":
        raise ReleaseError("Only test candidates are supported.")
    data = {"schema_version": 1, "component": _COMPONENT, "profile": profile,
            "status": "development-candidate", "version": version, "source_commit": source_commit,
            "dependencies_sha256": dependencies_sha256, "compatibility_sha256": compatibility_sha256,
            "artifacts": describe(root, artifact_names(version))}
    return encode_canonical(_validate(data))


def parse_manifest(raw: bytes) -> dict:
    try:
        return _validate(decode_canonical(raw))
    except ValueError as exc:
        raise ReleaseError("Invalid canonical release manifest.") from exc
