"""Stage a verified development candidate into a new scratch directory only."""
from hashlib import sha256
import json
from pathlib import Path
import os
import subprocess
import sys

from ..release import verify_manifest
from ..release.artifacts import read_artifact
from .backup import _safe_parent
from .health import RecoveryError


def stage_candidate(root: Path, public_key: bytes, *, version: str, commit: str, target: Path) -> dict:
    # Only a test candidate signed by the independently trusted caller may execute.
    _safe_parent(target.parent)
    manifest = verify_manifest(root, read_artifact(root, "manifest.json", 256 * 1024),
                               read_artifact(root, "manifest.ed25519", 64), public_key,
                               expected_version=version, expected_commit=commit)
    entry = manifest["artifacts"][0]
    package = read_artifact(root, entry["name"])
    if len(package) != entry["size"] or sha256(package).hexdigest() != entry["sha256"]:
        raise RecoveryError("Staged artifact changed after verification.")
    try:
        target.mkdir(mode=0o700, parents=False, exist_ok=False)
        path = target / entry["name"]
        with path.open("xb") as stream:
            stream.write(package)
        # Run an isolated local diagnostic from scratch, not a production service.
        env = {"PATH": os.defpath, "PYTHONDONTWRITEBYTECODE": "1"}
        result = subprocess.run([sys.executable, str(path), "doctor"], cwd=target,
                                env=env, capture_output=True, text=True, timeout=10, check=True)
        report = json.loads(result.stdout)
        if report.get("ready") is not True or report.get("network_enabled") is not False or report.get("version") != version:
            raise RecoveryError("Staged candidate failed diagnostics.")
        return {"ready": True, "status": "test-staged", "version": version, "commit": commit,
                "artifact_sha256": entry["sha256"], "production_deployed": False}
    except (OSError, ValueError, subprocess.SubprocessError) as exc:
        raise RecoveryError("Local test-stage operation failed.") from exc
