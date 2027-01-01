"""Create deterministic shared source bundle from exact tracked Git blobs."""
from __future__ import annotations
import ast
import json
import subprocess
from pathlib import Path
from zipfile import ZipFile
from hashlib import sha256
from build import write_entry, RUNNER

_PREFIXES = ("js/", "native/", "contracts/", "fixtures/", "registry/", "scripts/native_bench/", "scripts/operator/")
_FILES = ("README.md", "requirements-offline-linux-x64.lock", "requirements-offline-armv7-cp313.lock", "docs/BUILD_SCOPE_PLAN.md", "scripts/native_bench_fixture.py", "scripts/native_bench_provider.py", "scripts/native_bench_summary.py", "scripts/bench_preflight.py", "scripts/bench_diagnostic_smoke.py", "scripts/ecosystem_release.py", "scripts/build.py")
_MAX_BYTES = 64 * 1024 * 1024


def git_bytes(root: Path, *args: str) -> bytes:
    return subprocess.run(["git", "-C", str(root), *args], capture_output=True, check=True).stdout


def validate_candidate_metadata(root: Path, revision: str, target: Path, *, shared: bool) -> str:
    """Reject a mismatched committed version/matrix before writing either artifact."""
    source = ast.parse(git_bytes(root, "show", revision + ":src/lfc_foundation/version.py"))
    versions = [ast.literal_eval(node.value) for node in source.body
                if isinstance(node, ast.Assign) and any(isinstance(t, ast.Name) and t.id == "VERSION" for t in node.targets)]
    matrix = json.loads(git_bytes(root, "show", revision + ":registry/consumer-compatibility.json"))
    if (len(versions) != 1 or type(versions[0]) is not str or
            matrix.get("provider") != "LFC-Foundation" or matrix.get("provider_version") != versions[0] or
            matrix.get("release_status") != "development-candidate" or matrix.get("product_acceptance") != "pending-owner"):
        raise ValueError("Candidate version and compatibility matrix do not agree.")
    suffix = "-shared.zip" if shared else ".pyz"
    if target.name != f"lfc-foundation-{versions[0]}{suffix}":
        raise ValueError("Candidate output name differs from committed version.")
    return versions[0]


def build_shared(root: Path, revision: str, target: Path) -> None:
    validate_candidate_metadata(root, revision, target, shared=True)
    entries = git_bytes(root, "ls-tree", "-r", "-z", revision).split(b"\0")
    chosen = []
    for entry in entries:
        if not entry:
            continue
        metadata, path = entry.split(b"\t", 1)
        name = path.decode("utf-8")
        if name not in _FILES and not name.startswith(_PREFIXES):
            continue
        mode, kind, object_id = metadata.split(b" ")
        if (mode != b"100644" or kind != b"blob" or "\\" in name or
                any(part in ("", ".", "..") for part in name.split("/"))):
            raise ValueError("Unsupported source bundle member.")
        chosen.append((name, object_id.decode("ascii")))
    if not chosen or not all(any(name.startswith(prefix) for name, _ in chosen) for prefix in _PREFIXES):
        raise ValueError("Incomplete shared source bundle.")
    total = 0
    with ZipFile(target, "x") as archive:
        for name, object_id in sorted(chosen):
            size = int(git_bytes(root, "cat-file", "-s", object_id))
            total += size
            if size < 0 or total > _MAX_BYTES:
                raise ValueError("Source bundle exceeds limit.")
            payload = git_bytes(root, "cat-file", "blob", object_id)
            if len(payload) != size:
                raise ValueError("Git blob size mismatch.")
            write_entry(archive, name, payload)

def build_python(root: Path, revision: str, target: Path) -> Path:
    """Use committed bytes for the candidate Python artifact, not working files."""
    validate_candidate_metadata(root, revision, target, shared=False)
    entries = git_bytes(root, "ls-tree", "-r", "-z", revision, "--", "src/lfc_foundation").split(b"\0")
    chosen = []
    for entry in entries:
        if not entry:
            continue
        metadata, path = entry.split(b"\t", 1)
        name = path.decode("utf-8")
        if not name.endswith(".py"):
            continue
        mode, kind, object_id = metadata.split(b" ")
        if mode != b"100644" or kind != b"blob" or "\\" in name:
            raise ValueError("Invalid Python package member.")
        chosen.append((name.removeprefix("src/"), object_id.decode("ascii")))
    if not any(name == "lfc_foundation/cli.py" for name, _ in chosen):
        raise ValueError("Python candidate incomplete.")
    total = 0
    with ZipFile(target, "x") as archive:
        write_entry(archive, "__main__.py", RUNNER)
        for name, object_id in sorted(chosen):
            size = int(git_bytes(root, "cat-file", "-s", object_id))
            total += size
            if size < 0 or total > _MAX_BYTES:
                raise ValueError("Python package exceeds limit.")
            payload = git_bytes(root, "cat-file", "blob", object_id)
            if len(payload) != size:
                raise ValueError("Git blob size mismatch.")
            write_entry(archive, name, payload)
    digest = sha256(target.read_bytes()).hexdigest()
    target.with_name(target.name + ".sha256").write_text(f"{digest}  {target.name}\n", encoding="utf-8")
    return target
