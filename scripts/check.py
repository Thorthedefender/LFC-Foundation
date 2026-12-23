"""Run the local Foundation unit/CLI/package validation, no external services."""
from __future__ import annotations

from hashlib import sha256
from importlib.metadata import version as distribution_version, PackageNotFoundError
import json
import os
from pathlib import Path
import subprocess
from shutil import which
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]


def run(cmd: list[str], *, cwd: Path, env: dict[str, str]) -> subprocess.CompletedProcess[str]:
    return subprocess.run(cmd, cwd=cwd, env=env, check=True, capture_output=True, text=True)


def main() -> int:
    env = os.environ.copy()
    env["PYTHONPATH"] = str(ROOT / "src")
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    if not which("openssl"):
        print("OpenSSL required for ephemeral local TLS fixture.", file=sys.stderr)
        return 1
    try:
        if any(distribution_version(name)!=pinned for name,pinned in {'cryptography':'50.0.0','cffi':'2.1.1','pycparser':'3.0'}.items()):
            raise ValueError('wrong version')
    except (PackageNotFoundError,ValueError):
        print('Install the hash-pinned offline requirements for the supported CPython/Linux target before full checks.',file=sys.stderr)
        return 1
    tests = run([sys.executable, "-m", "unittest", "discover", "-s", "tests", "-v"], cwd=ROOT, env=env)
    print(tests.stdout + tests.stderr, end="")
    node = which("node")
    if not node:
        print("Node.js required for cross-language value tests.", file=sys.stderr)
        return 1
    browser_values = run([node, "--test", "tests/js/values.test.mjs", "tests/js/presentation.test.mjs"], cwd=ROOT, env=env)
    print(browser_values.stdout + browser_values.stderr, end="")
    presentation = run([sys.executable, str(ROOT / "scripts" / "check_presentation.py")], cwd=ROOT, env=env)
    print(presentation.stdout + presentation.stderr, end="")
    receipts = run([sys.executable, str(ROOT / "scripts" / "check_native_receipts.py")], cwd=ROOT, env=env)
    print(receipts.stdout + receipts.stderr, end="")
    windows_bench = run([sys.executable, str(ROOT / "scripts" / "check_windows_bench.py")], cwd=ROOT, env=env)
    print(windows_bench.stdout + windows_bench.stderr, end="")
    owner_proof = run([sys.executable, str(ROOT / "scripts" / "check_owner_device_proof.py")], cwd=ROOT, env=env)
    print(owner_proof.stdout + owner_proof.stderr, end="")
    with tempfile.TemporaryDirectory(prefix="lfc-check-") as temp:
        work = Path(temp)
        artifacts = []
        for label in ("first", "second"):
            out = work / label
            result = run([sys.executable, str(ROOT / "scripts" / "build.py"), "--output-dir", str(out)], cwd=work, env=env)
            print(result.stdout, end="")
            files = list(out.glob("*.pyz"))
            if len(files) != 1:
                raise RuntimeError("Expected one package artifact.")
            artifacts.append(files[0])
        left, right = artifacts
        if left.read_bytes() != right.read_bytes():
            raise RuntimeError("Repeated builds differ.")
        calculated = sha256(left.read_bytes()).hexdigest()
        if left.with_name(left.name + ".sha256").read_text(encoding="utf-8").split()[0] != calculated:
            raise RuntimeError("Package checksum mismatch.")
        isolated = env.copy()
        isolated.pop("PYTHONPATH", None)
        doctor = run([sys.executable, str(left), "doctor"], cwd=work, env=isolated)
        report = json.loads(doctor.stdout)
        if not report.get("ready") or report.get("network_enabled") is not False:
            raise RuntimeError("Packaged local diagnostic failed.")
        version = run([sys.executable, str(left), "version"], cwd=work, env=isolated)
        if version.stdout.strip() != report["version"]:
            raise RuntimeError("Packaged version mismatch.")
        good_config = work / "local.json"
        good_config.write_text('{"schema_version":1,"profile":"test","log_level":"INFO"}', encoding="utf-8")
        good = run([sys.executable, str(left), "doctor", "--config", str(good_config)], cwd=work, env=isolated)
        if json.loads(good.stdout)["profile"] != "test":
            raise RuntimeError("Packaged config path failed.")
        bad_config = work / "bad.json"
        bad_config.write_text('{"schema_version":1,"profile":"production","log_level":"INFO"}', encoding="utf-8")
        bad = subprocess.run([sys.executable, str(left), "doctor", "--config", str(bad_config)], cwd=work, env=isolated, capture_output=True, text=True)
        if bad.returncode != 2 or json.loads(bad.stderr)["code"] != "CONFIG_INVALID":
            raise RuntimeError("Packaged invalid-config denial failed.")
        valid = run([sys.executable, str(left), "validate-governance", "--governance", str(ROOT / "registry" / "governance.json"), "--dependencies", str(ROOT / "registry" / "dependencies.json")], cwd=work, env=isolated)
        if json.loads(valid.stdout) != {"ok": True, "issue_count": 0, "issues": []}:
            raise RuntimeError("Packaged inventory validation failed.")
        invalid_registry = work / "invalid-inventory.json"
        invalid_registry.write_text('{"schema_version":1,"records":[{}],"compatibility":[]}', encoding="utf-8")
        invalid = subprocess.run([sys.executable, str(left), "validate-governance", "--governance", str(ROOT / "registry" / "governance.json"), "--dependencies", str(invalid_registry)], cwd=work, env=isolated, capture_output=True, text=True)
        if invalid.returncode != 3 or json.loads(invalid.stdout)["ok"] is not False:
            raise RuntimeError("Packaged invalid inventory did not fail closed.")
        values_check = run([sys.executable, str(ROOT / "tests" / "packaged_values_smoke.py"), str(left)], cwd=work, env=isolated)
        print(values_check.stdout, end="")
        contract_dir = ROOT / "contracts" / "examples"
        contract = str(contract_dir / "demo-v1.json")
        c = run([sys.executable, str(left), "contract-check", "--contract", contract], cwd=work, env=isolated)
        if json.loads(c.stdout)["operation_count"] != 2:
            raise RuntimeError("Packaged contract validation failed.")
        compare = subprocess.run([sys.executable, str(left), "contract-compare", "--old", contract, "--new", str(contract_dir / "demo-v1-breaking.json")], cwd=work, env=isolated, capture_output=True, text=True)
        if compare.returncode != 3 or json.loads(compare.stdout)["compatible"]:
            raise RuntimeError("Packaged breaking-change check failed.")
        reference = run([sys.executable, str(left), "framework-demo", "--label", "Synthetic packaged fixture"], cwd=work, env=isolated)
        state = json.loads(reference.stdout)
        if not state["startup"]["ready"] or state["result"]["label"] != "Synthetic packaged fixture" or state["shutdown"]["state"] != "STOPPED":
            raise RuntimeError("Packaged framework reference failed.")
        comm=run([sys.executable,str(ROOT / "tests" / "packaged_communication_smoke.py"),str(left)],cwd=work,env=isolated)
        print(comm.stdout,end="")
        identity=run([sys.executable,str(ROOT / "tests" / "packaged_identity_smoke.py"),str(left)],cwd=work,env=isolated)
        print(identity.stdout,end="")
        permission=run([sys.executable,str(ROOT / "tests" / "packaged_permissions_smoke.py"),str(left)],cwd=work,env=isolated)
        print(permission.stdout,end="")
        security=run([sys.executable,str(ROOT / "tests" / "packaged_security_smoke.py"),str(left)],cwd=work,env=isolated)
        print(security.stdout,end="")
        demo=run([sys.executable,str(left),"diagnostic-demo"],cwd=work,env=isolated)
        data=json.loads(demo.stdout)
        if data["event"]["correlation_id"]!=data["problem"]["correlation_id"] or "SYNTHETIC-DO-NOT-EMIT" in demo.stdout:
            raise RuntimeError("Packaged diagnostic reference failed.")
        data_smoke=run([sys.executable,str(ROOT / "tests" / "packaged_data_smoke.py"),str(left)],cwd=work,env=isolated)
        print(data_smoke.stdout,end="")
        payment=run([sys.executable,str(ROOT / "tests" / "packaged_payment_smoke.py"),str(left)],cwd=work,env=isolated)
        print(payment.stdout,end="")
        offline=run([sys.executable,str(ROOT / "tests" / "packaged_offline_smoke.py"),str(left)],cwd=work,env=isolated)
        print(offline.stdout,end="")
        release=run([sys.executable,str(ROOT / "tests" / "packaged_release_smoke.py"),str(left)],cwd=work,env=isolated)
        print(release.stdout,end="")
        print("Package checks passed: deterministic build, SHA-256, isolated CLI, inventory, values, contracts, lifecycle, communication, identity, permission, security, diagnostics, data migrations, synthetic payments, encrypted offline sync and signed test-candidate verification.")
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except subprocess.CalledProcessError as exc:
        print(exc.stdout or "", end="")
        print(exc.stderr or "", end="", file=sys.stderr)
        raise SystemExit(exc.returncode) from exc
