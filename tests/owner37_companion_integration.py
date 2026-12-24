"""Actual additive composition, safe denial and original ARM313 signed admission."""
from pathlib import Path
from tempfile import TemporaryDirectory
from subprocess import run
from hashlib import sha256
from zipfile import ZipFile
import json
import os
import sys

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/"scripts"))
from build_owner37_companion import build,tree,validate_tree,HOST_COMMIT,HOST_TREE
from owner37_companion.compose import BASE_SHA,DEVELOPMENT_SHA,CHANGED,digest,index

STAGES=("source","anchor","successor","rollback","recovery","account-recovery","owner-reports","owner-reports-retry")


def sha(path):
    return sha256(path.read_bytes()).hexdigest()


def check(base,development,execute=False):
    assert sha(base)==BASE_SHA and sha(development)==DEVELOPMENT_SHA
    with TemporaryDirectory(prefix="lfc-owner37-companion-review-") as td:
        root=Path(td);zip1=root/"companion1.zip";zip2=root/"companion2.zip"
        build(base,development,zip1);build(base,development,zip2)
        assert zip1.read_bytes()==zip2.read_bytes() and zip1.stat().st_size<400000
        companion=root/"companion"
        with ZipFile(zip1) as source:
            assert not any(n.startswith("overlay/artifacts/") for n in source.namelist())
            source.extractall(companion)  # locally authored, deterministic and independently verified
        compose=companion/"compose.py";target=root/"new-test"
        def command(a,b,c):
            return run([sys.executable,str(compose),str(a),str(b),str(c)],capture_output=True,text=True)
        assert command(base,development,target).returncode==0
        def rows(folder):
            return {str(p.relative_to(folder)):(p.read_bytes(),p.stat().st_mode&0o777)
                    for p in folder.rglob("*") if p.is_file() and "__pycache__" not in p.relative_to(folder).parts}
        before=rows(target)
        validate_tree(before,tree(HOST_COMMIT,HOST_TREE))
        assert index(before)==json.loads((companion/"manifest.json").read_bytes())["final"]
        assert not (target/"private-env").exists() and not (target/"private-test").exists()
        assert command(base,development,target).returncode==2 and rows(target)==before
        assert command(base,development,target/"new-inside").returncode==2 and rows(target)==before
        link=root/"linked";link.symlink_to(target,target_is_directory=True)
        assert command(base,development,link).returncode==2 and rows(target)==before
        tampered=root/"wrong.zip";data=base.read_bytes()
        tampered.write_bytes(data[:-1]+bytes([data[-1]^1]))
        denied=root/"denied"
        assert command(tampered,development,denied).returncode==2 and not denied.exists()
        tampered.write_bytes(development.read_bytes()[:-1])
        assert command(base,tampered,denied).returncode==2 and not denied.exists()
        overlay=companion/"overlay"/"OWNER37-SUPPLEMENT.md";raw=overlay.read_bytes()
        overlay.write_bytes(raw+b"bad")
        assert command(base,development,denied).returncode==2 and not denied.exists()
        overlay.write_bytes(raw)
        assert run(["sha256sum","--quiet","-c","SHA256SUMS.txt"],cwd=target).returncode==0
        for shell in target.glob("*.sh"):
            assert run(["bash","-n",str(shell)]).returncode==0
        assert run(["bash","prepare-pi.sh"],cwd=target,capture_output=True).returncode!=0
        assert not (target/"private-env").exists() and not (target/"private-test").exists()
        # Original archive recipes/wheels/pip/lock bytes identical; only
        # separately pinned three new artifacts from the checkpoint were added.
        with ZipFile(base) as old:
            prefix="LFC-Round3-TEST-Recovery-Preparation/"
            keep=[n[len(prefix):] for n in old.namelist() if n.startswith(prefix+"wheelhouse/") or n.startswith(prefix+"recipes/")]
            keep+=["pip-26.3-py3-none-any.whl","requirements-offline-armv7-cp313.lock"]
            assert all((target/n).read_bytes()==old.read(prefix+n) for n in keep)
        with ZipFile(development) as dev:
            assert all((target/n).read_bytes()==dev.read(n) for n in CHANGED)
        print("PASS: deterministic additive composition, exact Git tree and final files/modes, immutable originals, collision/symlink/tamper denial, x64 setup denied.",flush=True)
        # One disposable external synthetic signer; never inside the prep.
        keys=root/"keys"
        run([sys.executable,"-E","scripts/provision_test_signing.py","--directory",str(keys),"--confirm-test-only"],cwd=target,check=True,capture_output=True)
        ed=keys/"release-ed25519.pub";p256=keys/"native-p256.pub"
        pins=[sha(ed),sha(p256)];cand={}
        for sequence,stage in enumerate(STAGES,1):
            output=root/stage
            signed=run(["bash","sign-candidate.sh",stage,str(keys),str(output)],cwd=target,
                       input="\n".join([*pins,"SIGN-TEST",""]),text=True,capture_output=True)
            assert signed.returncode==0,(stage,signed.stderr[-500:])
            pin=sha(output/"manifest.json")
            verify=[sys.executable,"-E","check_signed_input.py",stage,"--candidate",str(output),
                    "--expected-manifest-sha256",pin,"--trusted-key",str(ed),"--trusted-key-sha256",pins[0],
                    "--p256-key",str(p256),"--p256-key-sha256",pins[1]]
            assert run(verify,cwd=target,capture_output=True).returncode==0
            wrong=verify.copy();wrong[wrong.index("--expected-manifest-sha256")+1]="0"*64
            assert run(wrong,cwd=target,capture_output=True).returncode==2
            manifest=json.loads((output/"manifest.json").read_bytes())
            assert manifest["sequence"]==sequence and manifest["host_platform"]=="linux-armv7-cpython313"
            run([sys.executable,"-E","tests/ci_verify_arm313_semantic_integration.py",str(output),str(ed),"--admission-only"],
                cwd=target,check=True,capture_output=True,timeout=150)
            cand[stage]=output
            print(f"PASS: composed exact ARM313 signed stage {sequence} {stage}; all native receipts, wrong pin and admission denials",flush=True)
        if execute:
            for stage in ("owner-reports","owner-reports-retry"):
                run([sys.executable,"-E","tests/ci_verify_arm313_semantic_integration.py",str(cand[stage]),str(ed)],
                    cwd=target,check=True,timeout=900)
        assert rows(target)==before and not (target/"private-env").exists() and not (target/"private-test").exists()
        assert sha(base)==BASE_SHA and sha(development)==DEVELOPMENT_SHA
    print("PASS: additive companion and all 8 signed ARM313 stages; no actual ARM runtime, signature custody, CI or hardware changes.",flush=True)

if __name__=="__main__":
    check(*(Path(p).resolve() for p in sys.argv[1:3]),execute="--full" in sys.argv[3:])
