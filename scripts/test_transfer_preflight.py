"""Read-only initial Round 3 public transfer checks; never a signature approval."""
from argparse import ArgumentParser
from hashlib import sha256
from pathlib import Path
import json
import os
import re
import stat
import sys

ROOT=Path(__file__).resolve().parents[1]
if str(ROOT/"src") not in sys.path:sys.path.insert(0,str(ROOT/"src"))
from lfc_foundation.release.artifacts import read_artifact
from lfc_foundation.ecosystem.manifest import MAX_MANIFEST

FIELDS={
    "source_manifest_sha256":("lfc-r3-source","manifest.json",MAX_MANIFEST,None),
    "anchor_manifest_sha256":("lfc-r3-anchor","manifest.json",MAX_MANIFEST,None),
    "ed25519_public_sha256":(None,"release-ed25519.pub",32,32),
    "p256_public_sha256":(None,"native-p256.pub",65,65),
}
HASH=re.compile(r"[0-9a-f]{64}")


def _owned_canonical(path,kind):
    if not path.is_absolute() or path.resolve(strict=True)!=path:
        raise ValueError("canonical absolute path required")
    info=path.lstat()
    if not kind(info.st_mode) or info.st_uid!=os.geteuid():
        raise ValueError("normal user-owned expected input required")
    return info


def review(transfer,pins):
    """Compare only the exact four independently supplied public digest values."""
    if os.name!="posix" or os.geteuid()==0:
        raise ValueError("normal Linux/Pi user required")
    if set(pins)!=set(FIELDS) or any(type(v) is not str or not HASH.fullmatch(v) for v in pins.values()):
        raise ValueError("four exact lowercase SHA-256 values required, not paths")
    if len(set(pins.values()))!=4:
        raise ValueError("distinct independent reviewed digests required")
    transfer=Path(transfer)
    _owned_canonical(transfer,stat.S_ISDIR)
    expected={folder or name for folder,name,_,_ in FIELDS.values()}
    names=set()
    for p in transfer.iterdir():
        if p.name not in expected:raise ValueError("unexpected public transfer entry")
        names.add(p.name)
    if names!=expected:
        raise ValueError("expected only the two public keys and two signed candidate directories")
    checks={}
    for field,(folder,name,limit,size) in FIELDS.items():
        directory=transfer/folder if folder else transfer
        info=_owned_canonical(directory,stat.S_ISDIR)
        if folder and info.st_mode&0o077:
            checks[field]={"status":"private-directory-required","entry":folder,"observed_mode":format(stat.S_IMODE(info.st_mode),"04o")}
            # Do not read a candidate from an unprotected directory or alter it.
            continue
        _owned_canonical(directory/name,stat.S_ISREG)
        raw=read_artifact(directory,name,limit)
        if size is not None and len(raw)!=size:
            checks[field]={"status":"unexpected-public-key-length","entry":name}
        elif sha256(raw).hexdigest()!=pins[field]:
            checks[field]={"status":"digest-mismatch","entry":folder or name}
        else:
            checks[field]={"status":"matches-independent-digest","entry":folder or name}
    ready=all(c["status"]=="matches-independent-digest" for c in checks.values())
    return {"schema_version":1,"profile":"test","status":"input-pins-match" if ready else "input-review-required",
            "checks":checks,"signature_verified":False,"activation_authorized":False,
            "note":"Read-only input checks; run the exact kit signature/receipt verification and explicit setup review separately."}


def main():
    p=ArgumentParser(description=__doc__)
    p.add_argument("transfer",type=Path)
    for field in FIELDS:p.add_argument("--"+field.replace("_","-"),required=True)
    args=p.parse_args()
    pins={field:getattr(args,field) for field in FIELDS}
    for field,value in pins.items():
        if not HASH.fullmatch(value):
            p.exit(2,"Expected 64 lowercase hexadecimal characters, not a path, for --"+field.replace("_","-")+". No changes made.\n")
    try:result=review(args.transfer,pins)
    except (OSError,ValueError,TypeError):
        p.exit(2,"Public transfer review denied: expected canonical, owner-held public inputs and four independently recorded SHA-256 values. No changes made.\n")
    print(json.dumps(result,sort_keys=True,indent=2))
    if result["status"]!="input-pins-match":return 2
    return 0


if __name__=="__main__":raise SystemExit(main())
