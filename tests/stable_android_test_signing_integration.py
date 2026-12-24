"""Actual SDK signature and in-place compatibility checks, no Android install."""
from hashlib import sha256
from pathlib import Path
from tempfile import TemporaryDirectory
import secrets
import json
import subprocess
import sys

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/"scripts"))
from android_test_signing import provision,sign,review_update


def digest(path):return sha256(path.read_bytes()).hexdigest()


def denied(callback):
    try:callback()
    except (ValueError,OSError):return
    raise AssertionError("Unsafe signing/update accepted")


def run(sdk,old,new,owner_old,owner,*,versions=(23,25,16,17)):
    ordinary_before,ordinary_after,master_before,master_after=versions
    assert ordinary_before<ordinary_after and master_before<master_after
    with TemporaryDirectory(prefix="lfc-stable-apk-fixture-",dir="/tmp") as td:
        root=Path(td);signers=root/"signers";signers.mkdir(mode=0o700)
        output=root/"output";output.mkdir(mode=0o700)
        ordinary,master=signers/"ordinary",signers/"master"
        pwd=secrets.token_urlsafe(32);master_pwd=secrets.token_urlsafe(32)
        lane,owner_lane="attendee-staff-android","owner-android"
        denied(lambda:provision(ordinary,lane,pwd))
        ordinary_pin=provision(ordinary,lane,pwd,confirm_test_only=True)["signer_sha256"]
        owner_pin=provision(master,owner_lane,master_pwd,confirm_test_only=True)["signer_sha256"]
        assert ordinary_pin!=owner_pin
        denied(lambda:provision(ordinary,lane,pwd,confirm_test_only=True))
        custody={p:digest(p) for p in signers.rglob("*") if p.is_file()}
        original={p:digest(p) for p in (old,new,owner_old,owner)}
        baseline=output/"ordinary-old.apk";successor=output/"ordinary-new.apk";owner_base=output/"owner-old.apk"
        denied(lambda:sign(ordinary,lane,pwd,"0"*64,old,digest(old),baseline,sdk,confirm_new_baseline=True))
        denied(lambda:sign(ordinary,lane,pwd,ordinary_pin,old,"0"*64,baseline,sdk,confirm_new_baseline=True))
        denied(lambda:sign(ordinary,lane,"wrong-password-test-1234",ordinary_pin,old,digest(old),baseline,sdk,confirm_new_baseline=True))
        # An exposed or substituted keystore fails closed before signing.
        key_path=ordinary/"signer.p12"
        key_path.chmod(0o644)
        denied(lambda:sign(ordinary,lane,pwd,ordinary_pin,old,digest(old),baseline,sdk,confirm_new_baseline=True))
        key_path.chmod(0o600)
        assert not baseline.exists()
        first=sign(ordinary,lane,pwd,ordinary_pin,old,digest(old),baseline,sdk,confirm_new_baseline=True)
        assert first["status"]=="verified-test-baseline" and first["version_code"]==ordinary_before
        denied(lambda:sign(ordinary,lane,pwd,ordinary_pin,old,digest(old),baseline,sdk,confirm_new_baseline=True))
        result=sign(ordinary,lane,pwd,ordinary_pin,new,digest(new),successor,sdk,previous=baseline,previous_sha=digest(baseline))
        assert result["status"]=="verified-test-update" and result["version_code"]==ordinary_after and result["signer_sha256"]==first["signer_sha256"]
        report=review_update(baseline,digest(baseline),successor,digest(successor),lane,ordinary_pin,sdk)
        assert report["status"]=="verified-update-compatible" and not report["installation_authorized"]
        cli=[sys.executable,str(ROOT/"scripts/android_test_signing.py"),"review-update","--lane",lane,
             "--signer-sha256",ordinary_pin,"--android-sdk",str(sdk),"--previous",str(baseline),
             "--previous-sha256",digest(baseline),"--candidate",str(successor),"--candidate-sha256",digest(successor)]
        assert json.loads(subprocess.run(cli,check=True,capture_output=True,text=True,timeout=60).stdout)==report
        assert subprocess.run([*cli[:-1],"0"*64],capture_output=True,timeout=60).returncode==2
        wrong_version=output/"wrong-version.apk"
        denied(lambda:sign(ordinary,lane,pwd,ordinary_pin,old,digest(old),wrong_version,sdk,previous=successor,previous_sha=digest(successor)))
        denied(lambda:sign(ordinary,lane,pwd,ordinary_pin,new,digest(new),wrong_version,sdk,previous=successor,previous_sha=digest(successor)))
        denied(lambda:review_update(successor,digest(successor),baseline,digest(baseline),lane,ordinary_pin,sdk))
        denied(lambda:review_update(baseline,digest(baseline),successor,"0"*64,lane,ordinary_pin,sdk))
        # Dedicated Master trust cannot sign the ordinary package, or vice versa.
        denied(lambda:sign(master,owner_lane,master_pwd,owner_pin,old,digest(old),wrong_version,sdk,confirm_new_baseline=True))
        denied(lambda:sign(ordinary,owner_lane,pwd,ordinary_pin,owner,digest(owner),wrong_version,sdk,confirm_new_baseline=True))
        owner_result=sign(master,owner_lane,master_pwd,owner_pin,owner_old,digest(owner_old),owner_base,sdk,confirm_new_baseline=True)
        assert owner_result["version_code"]==master_before and owner_result["package"]=="lfc.owner.android"
        owner_next=output/"owner-new.apk"
        next_result=sign(master,owner_lane,master_pwd,owner_pin,owner,digest(owner),owner_next,sdk,previous=owner_base,previous_sha=digest(owner_base))
        assert next_result["version_code"]==master_after and next_result["signer_sha256"]==owner_result["signer_sha256"]
        assert review_update(owner_base,digest(owner_base),owner_next,digest(owner_next),owner_lane,owner_pin,sdk)["status"]=="verified-update-compatible"
        denied(lambda:review_update(baseline,digest(baseline),owner_base,digest(owner_base),lane,ordinary_pin,sdk))
        denied(lambda:sign(master,owner_lane,master_pwd,owner_pin,owner,digest(owner),wrong_version,sdk,previous=owner_next,previous_sha=digest(owner_next)))
        # A separate test certificate mimics the previous disposable installation.
        disposable=signers/"incompatible";alt_pin=provision(disposable,lane,pwd,confirm_test_only=True)["signer_sha256"]
        alternate=output/"alternate.apk"
        sign(disposable,lane,pwd,alt_pin,old,digest(old),alternate,sdk,confirm_new_baseline=True)
        denied(lambda:review_update(alternate,digest(alternate),successor,digest(successor),lane,ordinary_pin,sdk))
        denied(lambda:sign(ordinary,lane,pwd,ordinary_pin,new,digest(new),wrong_version,sdk,previous=alternate,previous_sha=digest(alternate)))
        exposed=root/"exposed";exposed.mkdir(mode=0o777);exposed.chmod(0o777)
        denied(lambda:sign(ordinary,lane,pwd,ordinary_pin,new,digest(new),exposed/"new.apk",sdk,previous=baseline,previous_sha=digest(baseline)))
        assert not any(exposed.iterdir()) and not wrong_version.exists()
        assert custody=={p:digest(p) for p in custody}
        assert original=={p:digest(p) for p in original}
        assert all(p.suffix==".apk" for p in output.iterdir())
        print(f"Actual SDK: stable TEST ordinary APK{ordinary_before}→{ordinary_after} signatures/package/version verified, separate Master APK{master_before}→{master_after} sign/continuity, wrong signer/package/pin/downgrade/repeat/overwrite denied. Disposable incompatible signer preserved; no install.")


if __name__=="__main__":
    if len(sys.argv) not in (6,10):raise SystemExit("usage: SDK OLD_ORDINARY NEW_ORDINARY OLD_OWNER NEW_OWNER [ORD_OLD ORD_NEW OWNER_OLD OWNER_NEW]")
    versions=tuple(map(int,sys.argv[6:])) if len(sys.argv)==10 else (23,25,16,17)
    run(*(Path(arg).resolve() for arg in sys.argv[1:6]),versions=versions)
