"""Exact fresh additive TEST composition and signed ARM313 admission."""
from pathlib import Path
from tempfile import TemporaryDirectory
from subprocess import run
from zipfile import ZipFile
import json,sys
ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/"scripts"))
from build_owner38_companion import build,tree,validate_tree,HOST_COMMIT,HOST_TREE
from owner38_companion.compose import (
    BASE_SHA,DEVELOPMENT_SHA,OWNER37_COMPANION_SHA,OWNER38_DEVELOPMENT_SHA,
    LANES,digest,index,base_inputs,
)

STAGES=((1,"source"),(2,"anchor"),(3,"successor"),(4,"rollback"),(5,"recovery"),
        (6,"account-recovery"),(7,"owner-reports"),(9,"owner-inventory"),(10,"owner-inventory-retry"))

def sha(path):return digest(path.read_bytes())

def rows(folder):
    return {str(p.relative_to(folder)):(p.read_bytes(),p.stat().st_mode&0o777)
            for p in folder.rglob("*") if p.is_file() and "__pycache__" not in p.relative_to(folder).parts}

def check(inputs,execute=False):
    pins=[BASE_SHA,DEVELOPMENT_SHA,OWNER37_COMPANION_SHA,OWNER38_DEVELOPMENT_SHA]
    assert list(map(sha,inputs))==pins
    with TemporaryDirectory(prefix="lfc-owner38-companion-review-") as td:
        root=Path(td);a=root/"a.zip";b=root/"b.zip"
        build(*inputs,a);build(*inputs,b);assert a.read_bytes()==b.read_bytes() and a.stat().st_size<400000
        companion=root/"companion"
        with ZipFile(a) as z:
            assert not any(n.startswith("overlay/artifacts/") for n in z.namelist())
            z.extractall(companion)
        target=root/"new";compose=companion/"compose.py"
        def command(sources,destination):
            return run([sys.executable,str(compose),*map(str,sources),str(destination)],capture_output=True,text=True)
        result=command(inputs,target);assert result.returncode==0,result.stderr
        actual=rows(target);validate_tree(actual,tree(HOST_COMMIT,HOST_TREE))
        assert index(actual)==json.loads((companion/"manifest.json").read_bytes())["final"]
        old=base_inputs(*inputs[:3])
        assert all(actual[k]==v for k,v in old.items() if k.startswith(("wheelhouse/","artifacts/","recipes/")))
        with ZipFile(inputs[3]) as z:
            assert all(actual[r[0]][0]==z.read(r[0]) for r in LANES.values())
        assert not (target/"private-test").exists() and not (target/"private-env").exists()
        for name in ("START-HERE.md","OWNER37-SUPPLEMENT.md","CI-REVIEW.md","ACCEPTANCE-CHECKLIST.md"):
            doc=(target/name).read_text()
            assert "owner-reports-retry" not in doc and "alternate stage8" not in doc and "explicitly allowed stage 8" not in doc
        assert "UNAPPROVED-OWNER38-REF" in (target/"CI-REVIEW.md").read_text()
        assert command(inputs,target).returncode==2 and rows(target)==actual
        assert command(inputs,target/"new-inside").returncode==2 and rows(target)==actual
        linked=root/"link";linked.symlink_to(target,target_is_directory=True)
        assert command(inputs,linked).returncode==2 and rows(target)==actual
        bad=root/"bad.zip";denied=root/"denied"
        for i,original in enumerate(inputs):
            bad.write_bytes(original.read_bytes()[:-1])
            changed=list(inputs);changed[i]=bad
            assert command(changed,denied).returncode==2 and not denied.exists()
        overlay=companion/"overlay"/"OWNER38-SUPPLEMENT.md";raw=overlay.read_bytes();overlay.write_bytes(raw+b"x")
        assert command(inputs,denied).returncode==2 and not denied.exists()
        overlay.write_bytes(raw)
        assert run(["sha256sum","--quiet","-c","SHA256SUMS.txt"],cwd=target).returncode==0
        for shell in target.glob("*.sh"):assert run(["bash","-n",str(shell)]).returncode==0
        assert run(["bash","prepare-pi.sh"],cwd=target,capture_output=True).returncode!=0
        keys=root/"keys";run([sys.executable,"-E","scripts/provision_test_signing.py","--directory",str(keys),"--confirm-test-only"],cwd=target,check=True,capture_output=True)
        ed=keys/"release-ed25519.pub";p256=keys/"native-p256.pub"
        assert run(["bash","sign-candidate.sh","owner-reports-retry",str(keys),str(root/"eight")],cwd=target,capture_output=True).returncode==2
        assert not (root/"eight").exists()
        assert run([sys.executable,"-E","check_signed_input.py","owner-reports-retry"],cwd=target,capture_output=True).returncode==2
        print("PASS: deterministic exact Owner38 composition, prior wheels/artifacts/recipes unchanged, all four input and overlay tamper, collision, nesting, symlink and stage8 denial",flush=True)
        for sequence,stage in STAGES:
            output=root/stage
            signed=run(["bash","sign-candidate.sh",stage,str(keys),str(output)],cwd=target,input="\n".join([sha(ed),sha(p256),"SIGN-TEST",""]),text=True,capture_output=True)
            assert signed.returncode==0,(stage,signed.stderr[-500:])
            pin=sha(output/"manifest.json")
            verify=[sys.executable,"-E","check_signed_input.py",stage,"--candidate",str(output),"--expected-manifest-sha256",pin,
                    "--trusted-key",str(ed),"--trusted-key-sha256",sha(ed),"--p256-key",str(p256),"--p256-key-sha256",sha(p256)]
            assert run(verify,cwd=target,capture_output=True).returncode==0
            wrong=verify.copy();wrong[wrong.index("--expected-manifest-sha256")+1]="0"*64
            assert run(wrong,cwd=target,capture_output=True).returncode==2
            manifest=json.loads((output/"manifest.json").read_bytes());assert manifest["sequence"]==sequence and manifest["host_platform"]=="linux-armv7-cpython313"
            run([sys.executable,"-E","tests/ci_verify_arm313_semantic_integration.py",str(output),str(ed),"--admission-only"],cwd=target,check=True,capture_output=True,timeout=150)
            if execute and sequence in (9,10):
                run([sys.executable,"-E","tests/ci_verify_arm313_semantic_integration.py",str(output),str(ed)],cwd=target,check=True,capture_output=True,timeout=900)
            print(f"PASS: fresh composed exact ARM313 stage {sequence} {stage} signed receipts and wrong-pin/admission denials",flush=True)
        assert rows(target)==actual and list(map(sha,inputs))==pins
    print("PASS: all nine stage admissions, immutable prior four inputs, no real PI setup, publication or CI.",flush=True)

if __name__=="__main__":
    check([Path(p).resolve() for p in sys.argv[1:5]],execute="--full" in sys.argv[5:])
