#!/usr/bin/env python3
"""Build a small additive Owner37 preparation companion, not a second base kit."""
from argparse import ArgumentParser
from hashlib import sha1
from pathlib import Path
from subprocess import check_output
from zipfile import ZIP_DEFLATED, ZipFile, ZipInfo
import json
import stat
import sys

from owner37_companion.compose import (
    BASE_SHA, BASE_ROOT, DEVELOPMENT_SHA, CHANGED, archive, compose_data,
    digest, index, json_unique, require, safe_name, verify_base,
)

ROOT = Path(__file__).resolve().parents[1]
TOOLS = ROOT/"scripts/owner37_companion"
BASE_COMMIT = "487c703bc5f1b6392df1905bab6d420c9e7a4f93"
BASE_TREE = "8d57fd8c4ebecb3f422a25662d536847dc62d372"
HOST_COMMIT = "bdc439071eb6b3a3fe467cdab0efd32cbd2bd78f"
HOST_TREE = "e54651a6a665f92223a6bab3d3e7727380b52b67"
HOST_REF = "round3-owner37-companion-20261224"


def git(*args):
    return check_output(["git","-C",str(ROOT),*args])


def tree(commit, expected):
    require(git("rev-parse",commit+"^{tree}").decode().strip()==expected,"host source tree mismatch")
    out={}
    for row in git("ls-tree","-r",commit).decode().splitlines():
        left,name=row.split("\t");mode,kind,blob=left.split()
        require(kind=="blob" and mode in ("100644","100755"),"unexpected host source member")
        safe_name(name);out[name]=(blob,0o755 if mode=="100755" else 0o644)
    return out


def blob_sha(raw):
    return sha1(b"blob "+str(len(raw)).encode()+b"\x00"+raw).hexdigest()


def validate_tree(files, expected):
    for name,(blob,mode) in expected.items():
        require(name in files and blob_sha(files[name][0])==blob and files[name][1]==mode,
                "host source byte/mode mismatch: "+name)


def change_text(base,name,fn,overlay):
    original,mode=base[name]
    changed=fn(original.decode("utf-8")).encode("utf-8")
    require(changed!=original,"missing wrapper/document change: "+name)
    overlay[name]=(changed,mode)


def replace_once(text,old,new):
    require(text.count(old)==1,"unexpected old wrapper text")
    return text.replace(old,new,1)


def json_bytes(data):
    return (json.dumps(data,sort_keys=True,separators=(",",":"))+"\n").encode()


def build(base_path,development_path,destination):
    base=archive(base_path,BASE_SHA,BASE_ROOT);verify_base(base)
    development=archive(development_path,DEVELOPMENT_SHA)
    before,after=tree(BASE_COMMIT,BASE_TREE),tree(HOST_COMMIT,HOST_TREE)
    validate_tree(base,before)
    require(set(before)<=set(after),"host source deletion not supported")
    overlay={}
    for name,(blob,mode) in after.items():
        if before.get(name)!=(blob,mode):
            data=git("cat-file","blob",blob)
            require(blob_sha(data)==blob and (name in before or name not in base),"host source overlay conflict")
            overlay[name]=(data,mode)
    # Exactly three independently reviewed new lanes; other nine must be byte-identical.
    old_recipe=json_unique(base["recipes/account-recovery.json"][0])
    new_recipe=json_unique(development["successor-recipe.json"][0])
    require(set(old_recipe["components"])==set(new_recipe["components"]) and len(new_recipe["components"])==12
            and new_recipe["connected_adapter"]==old_recipe["connected_adapter"],"recipe scope mismatch")
    changed={name for name,row in new_recipe["components"].items() if old_recipe["components"][name]!=row}
    require(changed=={"owner-service","owner-windows","owner-android"},"exact three-lane successor required")
    require({new_recipe["components"][n]["file"] for n in changed}==set(CHANGED),"changed archive paths mismatch")
    for name,row in new_recipe["components"].items():
        files=development if name in changed else base
        require(row["file"] in files and digest(files[row["file"]][0])==row["sha256"],"artifact pin mismatch")
    overlay["recipes/owner-reports.json"]=(development["successor-recipe.json"][0],0o644)
    overlay["recipes/owner-reports-retry.json"]=overlay["recipes/owner-reports.json"]
    overlay["owner-successor.sh"]=((TOOLS/"owner-successor.sh").read_bytes(),0o755)
    overlay["OWNER37-SUPPLEMENT.md"]=((TOOLS/"OWNER37-SUPPLEMENT.md").read_bytes(),0o644)
    overlay["COMPANION-VALIDATION.md"]=((TOOLS/"COMPANION-VALIDATION.md").read_bytes(),0o644)
    change_text(base,"sign-candidate.sh",lambda t:replace_once(
        replace_once(t,"source|anchor|successor|rollback|recovery|account-recovery ABSOLUTE","source|anchor|successor|rollback|recovery|account-recovery|owner-reports|owner-reports-retry ABSOLUTE"),
        "account-recovery) seq=6;; *)","account-recovery) seq=6;; owner-reports) seq=7;; owner-reports-retry) seq=8;; *)"),overlay)
    change_text(base,"check_signed_input.py",lambda t:replace_once(
        replace_once(t,'"successor","rollback","recovery","account-recovery"))','"successor","rollback","recovery","account-recovery","owner-reports","owner-reports-retry"))'),
        '"account-recovery":6}[args.stage]','"account-recovery":6,"owner-reports":7,"owner-reports-retry":8}[args.stage]'),overlay)
    old_policy=json_unique(base["CI-POLICY-DRAFT.json"][0])
    require(old_policy["workflows"][0]["head_sha"]==BASE_COMMIT,"base CI draft does not match exact host")
    old_policy["workflows"][0]["head_sha"]=HOST_COMMIT
    policy=json_bytes(old_policy).rstrip(b"\n")
    overlay["CI-POLICY-DRAFT.json"]=(policy,0o644)
    overlay["HOST-SOURCE.txt"]=(
        f"LFC-Foundation exact host tooling commit {HOST_COMMIT}\nGit tree {HOST_TREE}\n"
        "Source reconstructed from independently verified earlier preparation plus exact Git overlay; no private keys.\n"
        "F65 shipped runtime artifacts are independently pinned by recipe.\n"
        f"Source-only checkpoint {HOST_REF} verified at this commit; no Actions run. Recheck exact ref before any separately approved manual CI run.\n".encode(),0o644)
    change_text(base,"CI-REVIEW.md",lambda t:replace_once(
        replace_once(replace_once(t,BASE_COMMIT,HOST_COMMIT),
        "The separate source-only checkpoint branch\n`round3-test-preparation-recovery-20261224` was verified at this exact\ncommit without triggering an Action. Recheck that the real dispatch\nref still resolves to the pinned head before any owner approval.",
        f"This composed preparation pins the newer reviewed host tree. Source-only\nbranch `{HOST_REF}` resolved to the exact pinned head on 2026-12-24;\nno Actions run. Recheck the ref before any separately approved manual\nworkflow dispatch; the branch is not publication or CI authorization."),
        "9953aa36876f689a909b481f096fdc7647b83843f61323736b8f0dfa5ddca654",digest(policy))
        + "\n\nFor stage 7 or an explicitly allowed stage 8, use the same exact gates, complete native receipts and separate approved publication. See OWNER37-SUPPLEMENT.md for the mutually exclusive one-shot rollback tracks. Never rearm an existing consumed plan.\n",overlay)
    change_text(base,"READ-ME-FIRST.txt",lambda t:
        "COMPOSED OWNER37 ROUND 3 TEST PREPARATION - NEW FOLDER ONLY.\n"
        "Read OWNER37-SUPPLEMENT.md before START-HERE.md. The former six-stage ZIP is unchanged.\n"
        "This folder is an unsigned initial TEST preparation, not an update to an existing bench.\n"
        "Choose one rollback track before setup; actual signing, CI and hardware remain separate.\n\n"+t,overlay)
    change_text(base,"START-HERE.md",lambda t:
        replace_once(t,"# LFC Round 3: physical TEST preparation\n",
          "# LFC Round 3: physical TEST preparation\n\n**Composed Owner37 initial copy:** read OWNER37-SUPPLEMENT.md first. Choose the standard or alternate one-shot rollback track before initial setup; do not execute both on one host. This guide below retains the original stages.\n")
        +"\n## F. Exact Owner37 continuation\n\nAfter committed sequence 6, follow OWNER37-SUPPLEMENT.md for the reviewed sequence 7 and, only on the alternate rollback track, sequence 8.\n",overlay)
    change_text(base,"ACCEPTANCE-CHECKLIST.md",lambda t:
        "## Composed Owner37 route choice (mark one before setup)\n\n- [ ] Standard 1–7 with once-only rollback 4.\n- [ ] Alternate 1/2/3/6/7/8 with once-only rollback 7 (skip 4 and 5).\n\nFor the alternate path, substitute the actual Owner37 rollback 7/recovery 8 for the stage4/5 checks below. Never rearm a consumed plan.\n\n"+t+
        "\n## Exact Owner37 continuation\n- [ ] Exact signed stage7 (or alternate stage8) approved through normal CI and automatic watcher.\n- [ ] Retained v3 generation anchor, frozen v2 and current sequence distinct in local GUI.\n- [ ] Both separately opted-in registered Master native clients show actual redacted rollback/activation history on the approved ULA.\n- [ ] Physical native recovery, signer and app continuity verified; no real data or production.\n",overlay)
    change_text(base,"KIT-VALIDATION.md",lambda t:
        "# Composed Owner37 companion validation\n\nThe following base validation is historical, not evidence of current host source or physical acceptance. The new copy preserves exact original wheels, recipes and artifacts, overlays the reviewed host Git tree, adds three exact Owner37 lanes from the independently authenticated development checkpoint and checks final file/mode/digest coverage. See COMPANION-VALIDATION.md and OWNER37-SUPPLEMENT.md.\n\n"+t,overlay)
    result=compose_data(base,development,overlay)
    validate_tree(result,after)
    # The companion's immutable manifest fixes every final file and mode,
    # including regenerated SHA256SUMS.txt; no unexplained path or deletions.
    manifest={"schema_version":1,"base_sha256":BASE_SHA,"development_sha256":DEVELOPMENT_SHA,
              "host_commit":HOST_COMMIT,"host_tree":HOST_TREE,"overlay":index(overlay),"final":index(result)}
    payload={"compose.py":((TOOLS/"compose.py").read_bytes(),0o644),
             "manifest.json":(json_bytes(manifest),0o644),
             "READ-ME-FIRST.txt":(("OWNER37 ADDITIVE TEST PREPARATION COMPANION\n"
                "Keep both earlier ZIPs untouched. On Linux/Pi as your regular user (not sudo), verify the companion's independently supplied SHA-256, extract companion alone, and run:\n"
                "python3 compose.py /path/to/original-recovery-prep.zip /path/to/Owner37-development-checkpoint.zip /path/to/NEW-Test-Only\n"
                "This verifies both archives, composes exact new source and artifacts, and creates only a new directory. Read OWNER37-SUPPLEMENT.md before START-HERE.md. No actual setup, signing, CI or activation.\n").encode(),0o644)}
    payload.update({"overlay/"+name:value for name,value in overlay.items()})
    destination=Path(destination)
    with ZipFile(destination,"x",compression=ZIP_DEFLATED,compresslevel=9) as output:
        for name,(data,mode) in sorted(payload.items()):
            entry=ZipInfo(name,(2026,12,24,0,0,0));entry.create_system=3
            entry.external_attr=(stat.S_IFREG|mode)<<16;entry.compress_type=ZIP_DEFLATED
            output.writestr(entry,data)
    print(f"Companion {destination.name}: {destination.stat().st_size} bytes, SHA-256 {digest(destination.read_bytes())}; {len(overlay)} files, {len(result)} final files. No setup or publication.")


if __name__=="__main__":
    p=ArgumentParser(description=__doc__)
    p.add_argument("base",type=Path);p.add_argument("development",type=Path);p.add_argument("destination",type=Path)
    a=p.parse_args()
    try:build(a.base,a.development,a.destination)
    except (ValueError,OSError,KeyError,TypeError) as exc:p.exit(2,f"Companion build denied: {exc}\n")
