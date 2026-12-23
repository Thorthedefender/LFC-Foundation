"""Local fake read-only release source; never dispatch a workflow."""
from hashlib import sha256
from pathlib import Path
from tempfile import TemporaryDirectory
import sys

ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/"src"),str(ROOT/"scripts"),str(ROOT/"tests")]
from lfc_foundation.ecosystem.manifest import ReleaseError
from bench_update.cache import GitHubBenchCache
from ci_verify_cohort import verify_exact,HOST
from test_github_bench_release import Source


def run(cohort,key):
    files={p.name:p.read_bytes() for p in cohort.iterdir() if p.is_file()}
    digest=sha256(files["manifest.json"]).hexdigest()
    with TemporaryDirectory(prefix="lfc-ci-admission-") as td:
        cache=GitHubBenchCache(Path(td)/"cache",Source(files),key.read_bytes(),HOST)
        try:verify_exact(cache,"0"*64);raise AssertionError("Wrong workflow manifest admitted")
        except ReleaseError:pass
        actual=verify_exact(cache,digest)
        assert sha256((actual/"manifest.json").read_bytes()).hexdigest()==digest
    workflow=(ROOT/".github/workflows/manual-cohort-validation.yml").read_text()
    trigger=workflow.split("\npermissions:",1)[0].split("\non:\n",1)[1]
    assert "workflow_dispatch:" in trigger and all(f"{name}:" not in trigger for name in ("push","pull_request","schedule","workflow_run","repository_dispatch"))
    print("Exact signed x64 manual-CI cohort admission and wrong-manifest denial; manual dispatch only.")


if __name__=="__main__":run(*(Path(p).resolve() for p in sys.argv[1:]))
