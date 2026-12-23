"""Owner-local stable TEST APK signatures, never install or publish.

Separate ordinary and Master signer custody; no production key or data access.
"""
from argparse import ArgumentParser
from datetime import datetime, timedelta, timezone
from getpass import getpass
from hashlib import sha256
from pathlib import Path
from tempfile import TemporaryDirectory
import json
import os
import re
import stat
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT/"src"))
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.serialization import pkcs12
from cryptography.x509.oid import NameOID
from lfc_foundation.ecosystem.engine import sync_dir, write_new
from lfc_foundation.release.artifacts import read_artifact

LANES = {"attendee-staff-android":"lfc.android", "owner-android":"lfc.owner.android"}
ALIAS = b"lfc-stable-test-only"
HEX = re.compile(r"[0-9a-f]{64}")
LIMIT = 64*1024*1024


def require(condition):
    if not condition:
        raise ValueError("Stable TEST APK signing or continuity denied")


def canonical(path, *, new=False):
    path = Path(path).absolute()
    require(path.parent.resolve(strict=True) == path.parent)
    if new:
        require(not path.exists() and not path.is_symlink())
    else:
        require(path.resolve(strict=True) == path)
    return path


def overlap(left, right):
    return left == right or left in right.parents or right in left.parents


def private_directory(path):
    path = canonical(path)
    info = path.lstat()
    require(stat.S_ISDIR(info.st_mode) and info.st_uid == os.geteuid() and not info.st_mode & 0o077)
    require(not overlap(path, ROOT))
    return path


def password_bytes(value):
    require(type(value) is str and 16 <= len(value) <= 128 and value.isascii() and
            all(33 <= ord(c) <= 126 for c in value))
    return value.encode("ascii")


def subject(lane):
    require(lane in LANES)
    return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "LFC stable TEST only "+lane)])


def provision(directory, lane, passphrase, *, confirm_test_only=False):
    require(confirm_test_only is True)
    name = subject(lane)
    password = password_bytes(passphrase)
    directory = canonical(directory, new=True)
    require(not overlap(directory, ROOT))
    parent = directory.parent.lstat()
    require(stat.S_ISDIR(parent.st_mode) and parent.st_uid == os.geteuid() and not parent.st_mode & 0o022)
    key = rsa.generate_private_key(public_exponent=65537, key_size=3072)
    now = datetime.now(timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
            .serial_number(x509.random_serial_number()).not_valid_before(now-timedelta(minutes=1))
            .not_valid_after(now+timedelta(days=3650))
            .add_extension(x509.BasicConstraints(ca=False,path_length=None),critical=True)
            .sign(key,hashes.SHA256()))
    encoded = pkcs12.serialize_key_and_certificates(ALIAS,key,cert,None,serialization.BestAvailableEncryption(password))
    directory.mkdir(mode=0o700)
    write_new(directory/"signer.p12",encoded)
    write_new(directory/"public-certificate.der",cert.public_bytes(serialization.Encoding.DER))
    sync_dir(directory);sync_dir(directory.parent)
    return {"profile":"test","lane":lane,"package":LANES[lane],
            "signer_sha256":cert.fingerprint(hashes.SHA256()).hex(),"production_authorized":False}


def read_signer(directory, lane, passphrase, expected):
    root = private_directory(directory)
    require(type(expected) is str and HEX.fullmatch(expected))
    path = root/"signer.p12"
    info = path.lstat()
    require(stat.S_ISREG(info.st_mode) and info.st_uid == os.geteuid() and
            stat.S_IMODE(info.st_mode) == 0o600 and info.st_nlink == 1 and 0 < info.st_size <= 65536)
    data = read_artifact(root,path.name,65536)
    after = path.lstat()
    require(all(getattr(info,k)==getattr(after,k) for k in ("st_dev","st_ino","st_mode","st_uid","st_nlink","st_size","st_ctime_ns","st_mtime_ns")))
    key, cert, chain = pkcs12.load_key_and_certificates(data,password_bytes(passphrase))
    require(isinstance(key,rsa.RSAPrivateKey) and key.key_size >= 2048 and cert is not None and not chain)
    require(cert.subject == subject(lane) and cert.issuer == cert.subject and
            cert.fingerprint(hashes.SHA256()).hex() == expected and
            cert.public_key().public_numbers() == key.public_key().public_numbers() and
            cert.not_valid_before_utc <= datetime.now(timezone.utc) < cert.not_valid_after_utc)
    require(read_artifact(root,"public-certificate.der",16384) == cert.public_bytes(serialization.Encoding.DER))
    return root, data


def tools(sdk):
    base = canonical(sdk)/"build-tools"/"35.0.0"
    result = {name:base/name for name in ("apksigner","zipalign","aapt")}
    require(all(p.is_file() and os.access(p,os.X_OK) for p in result.values()))
    return result


def run(cmd, *, env=None, timeout=60):
    return subprocess.run([str(x) for x in cmd],check=True,capture_output=True,text=True,env=env,timeout=timeout).stdout


def checked_apk(path, expected):
    path = canonical(path)
    require(type(expected) is str and HEX.fullmatch(expected) and path.suffix==".apk")
    content = read_artifact(path.parent,path.name,LIMIT)
    require(sha256(content).hexdigest() == expected)
    return content


def metadata(apk, tool, lane):
    require(lane in LANES)
    raw = run([tool,"dump","badging",apk])
    match = re.match(r"package: name='([^']+)' versionCode='([0-9]+)' versionName='([^']+)'",raw)
    require(match is not None)
    package, code, version = match.groups()
    require(package == LANES[lane] and re.fullmatch(r"0\.1\.0-dev\.[1-9][0-9]{0,5}",version))
    require(int(code) == int(version.rsplit(".",1)[1]))
    return {"package":package,"version_code":int(code),"version":version}


def signed_metadata(apk, tool, lane, expected):
    meta = metadata(apk,tool["aapt"],lane)
    run([tool["zipalign"],"-c","4",apk])
    output = run([tool["apksigner"],"verify","--verbose","--print-certs",apk])
    pins = re.findall(r"^Signer #[0-9]+ certificate SHA-256 digest: ([0-9a-f]{64})$",output,re.M)
    require(pins == [expected] and "Verified using v2 scheme (APK Signature Scheme v2): true" in output
            and "Verified using v3 scheme (APK Signature Scheme v3): true" in output and
            "Number of signers: 1" in output)
    return meta


def review_update(previous, previous_sha, candidate, candidate_sha, lane, signer_sha, sdk):
    tool = tools(sdk)
    with TemporaryDirectory(prefix="lfc-apk-review-") as td:
        root = Path(td);old,new = root/"old.apk",root/"new.apk"
        write_new(old,checked_apk(previous,previous_sha));write_new(new,checked_apk(candidate,candidate_sha))
        before = signed_metadata(old,tool,lane,signer_sha);after = signed_metadata(new,tool,lane,signer_sha)
        require(after["version_code"]>before["version_code"])
        return {"profile":"test","lane":lane,**after,"previous_version_code":before["version_code"],
                "signer_sha256":signer_sha,"apk_sha256":candidate_sha,"status":"verified-update-compatible",
                "installation_authorized":False,"production_authorized":False}


def sign(directory,lane,passphrase,expected_signer,unsigned,unsigned_sha,output,sdk,
         *,previous=None,previous_sha=None,confirm_new_baseline=False):
    require(type(confirm_new_baseline) is bool and (previous is None)==(previous_sha is None)
            and ((previous is None) == confirm_new_baseline))
    root,secret = read_signer(directory,lane,passphrase,expected_signer)
    unsigned,output = canonical(unsigned),canonical(output,new=True)
    require(unsigned.name.endswith("-unsigned.apk") and output.suffix==".apk" and
            not overlap(root,unsigned) and not overlap(root,output) and not overlap(output,ROOT))
    destination_parent = output.parent.lstat()
    require(stat.S_ISDIR(destination_parent.st_mode) and destination_parent.st_uid == os.geteuid() and
            not destination_parent.st_mode & 0o022)
    if previous is not None:
        previous = canonical(previous)
        require(not overlap(root,previous) and previous != unsigned)
    tool = tools(sdk)
    with TemporaryDirectory(prefix="lfc-apk-sign-") as td:
        work = Path(td);source,target,pk = work/"input.apk",work/"signed.apk",work/"signer.p12"
        write_new(source,checked_apk(unsigned,unsigned_sha))
        meta = metadata(source,tool["aapt"],lane)
        run([tool["zipalign"],"-c","4",source])
        unsigned_check = subprocess.run([str(tool["apksigner"]),"verify",str(source)],capture_output=True,timeout=60)
        require(unsigned_check.returncode != 0)
        if previous is not None:
            old = work/"prior.apk";write_new(old,checked_apk(previous,previous_sha))
            before = signed_metadata(old,tool,lane,expected_signer)
            require(meta["version_code"] > before["version_code"])
        write_new(pk,secret)
        env = {**os.environ,"LFC_APK_TEST_PASSWORD":passphrase}
        run([tool["apksigner"],"sign","--ks",pk,"--ks-key-alias",ALIAS.decode(),
             "--ks-pass","env:LFC_APK_TEST_PASSWORD","--key-pass","env:LFC_APK_TEST_PASSWORD",
             "--min-sdk-version","26","--v1-signing-enabled","false","--v2-signing-enabled","true",
             "--v3-signing-enabled","true","--v4-signing-enabled","false","--out",target,source],env=env)
        require(signed_metadata(target,tool,lane,expected_signer)==meta)
        signed = read_artifact(work,target.name,LIMIT)
        # Recheck custody before publication. No private material enters output.
        require(read_signer(root,lane,passphrase,expected_signer)[1]==secret)
        with TemporaryDirectory(prefix=".lfc-signed-apk-",dir=output.parent) as staged:
            staged_path=Path(staged)/"new.apk";write_new(staged_path,signed)
            os.link(staged_path,output,follow_symlinks=False) # atomically fails if output exists
            sync_dir(output.parent)
    return {"profile":"test","lane":lane,**meta,"signer_sha256":expected_signer,
            "unsigned_sha256":unsigned_sha,"apk_sha256":sha256(signed).hexdigest(),
            "status":"verified-test-baseline" if previous is None else "verified-test-update",
            "installation_authorized":False,"production_authorized":False}


def main():
    parser=ArgumentParser(description=__doc__)
    modes=parser.add_subparsers(dest="mode",required=True)
    create=modes.add_parser("provision");create.add_argument("--directory",type=Path,required=True)
    create.add_argument("--lane",choices=LANES,required=True);create.add_argument("--confirm-test-only",action="store_true",required=True)
    signing=modes.add_parser("sign")
    signing.add_argument("--directory",type=Path,required=True);signing.add_argument("--unsigned",type=Path,required=True)
    signing.add_argument("--unsigned-sha256",required=True);signing.add_argument("--output",type=Path,required=True)
    signing.add_argument("--confirm-new-baseline",action="store_true")
    review=modes.add_parser("review-update");review.add_argument("--candidate",type=Path,required=True)
    review.add_argument("--candidate-sha256",required=True)
    for mode in (signing,review):
        mode.add_argument("--lane",choices=LANES,required=True);mode.add_argument("--signer-sha256",required=True)
        mode.add_argument("--android-sdk",type=Path,required=True)
        mode.add_argument("--previous",type=Path,required=mode==review)
        mode.add_argument("--previous-sha256",required=mode==review)
    args=parser.parse_args()
    try:
        if args.mode=="review-update":
            result=review_update(args.previous,args.previous_sha256,args.candidate,args.candidate_sha256,args.lane,args.signer_sha256,args.android_sdk)
        else:
            require(sys.stdin.isatty())
            password=getpass("Local TEST signer passphrase: ")
            if args.mode=="provision":
                require(password==getpass("Repeat passphrase: "))
                result=provision(args.directory,args.lane,password,confirm_test_only=args.confirm_test_only)
            else:
                result=sign(args.directory,args.lane,password,args.signer_sha256,args.unsigned,args.unsigned_sha256,
                            args.output,args.android_sdk,previous=args.previous,previous_sha=args.previous_sha256,
                            confirm_new_baseline=args.confirm_new_baseline)
        print(json.dumps(result,sort_keys=True));return 0
    except (ValueError,OSError,RuntimeError,subprocess.SubprocessError):
        print("Stable TEST APK signing or continuity denied; no install.",file=sys.stderr);return 2
    except KeyboardInterrupt:
        return 2


if __name__=="__main__":
    raise SystemExit(main())
