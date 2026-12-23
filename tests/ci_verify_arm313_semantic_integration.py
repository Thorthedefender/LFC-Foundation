"""Manual ARM313 admission and actual x64 semantic mirror; zero GitHub access."""
from hashlib import sha256
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT/"src"), str(ROOT/"scripts"), str(ROOT/"tests")]
from bench_update.cache import GitHubBenchCache
from ci_verify_arm313_semantic import INPUT_HOST, SEMANTIC_HOST, verify_exact_arm, semantic_checks
from ci_verify_cohort import verify_exact
from lfc_foundation.ecosystem.manifest import ReleaseError
from test_github_bench_release import Source


def denied(action):
    try:
        action()
    except ReleaseError:
        return
    raise AssertionError("Unexpected ARM313 admission")


def run(cohort, key, *, execute=True):
    files = {p.name: p.read_bytes() for p in cohort.iterdir() if p.is_file()}
    pub = key.read_bytes(); digest = sha256(files["manifest.json"]).hexdigest()
    with TemporaryDirectory(prefix="lfc-arm313-ci-admission-") as td:
        root = Path(td)
        def cache(name, contents=files, public=pub, host=INPUT_HOST):
            return GitHubBenchCache(root/name, Source(contents), public, host)
        denied(lambda: verify_exact_arm(cache("wrong-digest"), "0"*64))
        denied(lambda: verify_exact_arm(cache("wrong-key", public=b"x"*32), digest))
        denied(lambda: verify_exact_arm(cache("wrong-host", host=SEMANTIC_HOST), digest))
        denied(lambda: verify_exact(cache("x64-verifier", host=SEMANTIC_HOST), digest))
        sig = files["manifest.ed25519"]
        denied(lambda: verify_exact_arm(cache("wrong-signature",{**files,"manifest.ed25519":bytes([sig[0]^1])+sig[1:]}),digest))
        artifact = next(n for n in files if n.endswith(".pyz"))
        raw = files[artifact]
        denied(lambda: verify_exact_arm(cache("tamper",{**files,artifact:bytes([raw[0]^1])+raw[1:]}),digest))
        correct = cache("correct")
        with patch("ci_verify_arm313_semantic.connected_arguments", side_effect=ReleaseError("Unreviewed test cohort")):
            denied(lambda: verify_exact_arm(correct,digest))
        actual = verify_exact_arm(correct,digest)
        original = {p.name:sha256(p.read_bytes()).hexdigest() for p in actual.iterdir() if p.is_file()}
        if execute:
            semantic_checks(correct,actual,key,digest)
        assert {p.name:sha256(p.read_bytes()).hexdigest() for p in actual.iterdir() if p.is_file()} == original
        assert {p.name:p.read_bytes() for p in cohort.iterdir() if p.is_file()} == files
    workflow = (ROOT/".github/workflows/manual-arm313-semantic-validation.yml").read_text()
    trigger = workflow.split("\npermissions:",1)[0].split("\non:\n",1)[1]
    assert "workflow_dispatch:" in trigger and all(f"{name}:" not in trigger for name in ("push","pull_request","schedule","workflow_run","repository_dispatch"))
    assert "contents: read" in workflow and "contents: write" not in workflow
    assert "ARM313 signed input / x64 semantic checks only" in workflow
    assert "ci_verify_arm313_semantic.py" in workflow and "ci_verify_cohort.py" not in workflow
    print("Exact ARM313 signed input admission, wrong trust/host/digest/signature/artifact/selector denial and immutable original;" +
          (" actual x64 semantic simulations passed;" if execute else " admission only;") +
          " manual dispatch only; no ARM runtime acceptance.")


if __name__ == "__main__":
    run(*(Path(p).resolve() for p in sys.argv[1:3]),execute="--admission-only" not in sys.argv[3:])
