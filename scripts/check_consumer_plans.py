"""Validate exact five independent consumer plan checkouts; no consumer code execution."""
from hashlib import sha256
import argparse
import json
from pathlib import Path
import subprocess

ROOT = Path(__file__).resolve().parents[1]


def git(root, *args):
    return subprocess.run(["git", "-C", str(root), *args], capture_output=True, check=True).stdout


def check(root: Path) -> dict:
    pins = json.loads((ROOT / "fixtures/consumer-plan-pins-v1.json").read_text(encoding="utf-8"))
    result = {}
    for name, pin in pins["consumers"].items():
        checkout = root / name
        revision = git(checkout, "rev-parse", "HEAD").decode("ascii").strip()
        origin = git(checkout, "remote", "get-url", "origin").decode("utf-8").strip()
        plan = git(checkout, "show", revision + ":docs/BUILD_SCOPE_PLAN.md")
        if (origin != f"https://github.com/Thorthedefender/{name}.git" or revision != pin["commit"] or
                sha256(plan).hexdigest() != pin["scope_sha256"] or git(checkout, "status", "--porcelain")):
            raise ValueError(f"Consumer checkout pin mismatch: {name}")
        result[name] = {"commit": revision, "plan_sha256": pin["scope_sha256"], "status": "design-only"}
    return {"ok": True, "scope": "plan-baseline-only", "consumers": result,
            "runtime_integration_verified": False}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repo-root", type=Path, required=True)
    args = parser.parse_args()
    try:
        print(json.dumps(check(args.repo_root.absolute()), sort_keys=True))
        return 0
    except (OSError, ValueError, subprocess.CalledProcessError):
        print('{"ok":false,"scope":"plan-baseline-only"}')
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
