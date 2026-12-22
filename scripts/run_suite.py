"""Local Foundation test harness: bounded allowlisted suite and safe evidence summary."""
from datetime import datetime, timezone
import argparse
import json
import os
from pathlib import Path
import platform
import subprocess
import sys
import uuid

ROOT = Path(__file__).resolve().parents[1]
SUITES = {
    "unit": [sys.executable, "-m", "unittest", "discover", "-s", "tests"],
    "reference": [sys.executable, "-m", "unittest", "discover", "-s", "tests", "-p", "test_reference_ecosystem.py"],
    "full": [sys.executable, "scripts/check.py"],
    "candidate": [sys.executable, "scripts/check_release.py"],
}


def now():
    return datetime.now(timezone.utc).isoformat()


def run(suite: str) -> dict:
    command = SUITES[suite]
    env = os.environ.copy()
    env["PYTHONPATH"] = str(ROOT / "src")
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    commit = subprocess.run(["git", "-C", str(ROOT), "rev-parse", "HEAD"], capture_output=True, text=True, check=True).stdout.strip()
    dirty = bool(subprocess.run(["git", "-C", str(ROOT), "status", "--porcelain"], capture_output=True, check=True).stdout)
    started = now()
    try:
        result = subprocess.run(command, cwd=ROOT, env=env, timeout=180, check=False)
        code = result.returncode
    except subprocess.TimeoutExpired:
        code = 124
    return {"schema_version": 1, "component": "LFC-Foundation", "commit": commit,
            "clean_checkout": not dirty, "profile": "test", "suite": suite,
            "correlation_id": str(uuid.uuid4()), "environment": {"python": platform.python_version(),
            "platform": platform.system(), "machine": platform.machine()},
            "started": started, "ended": now(), "status": "passed" if code == 0 else "failed",
            "exit_code": code, "command": ["python", *command[1:]],
            "runtime_scope": "reference-fixture-only" if suite == "reference" else "foundation-local"}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("suite", choices=SUITES)
    args = parser.parse_args()
    report = run(args.suite)
    print(json.dumps(report, sort_keys=True), flush=True)
    return 0 if report["exit_code"] == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
