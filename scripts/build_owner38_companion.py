#!/usr/bin/env python3
"""Build a deterministic additive fresh TEST Owner38 companion."""
from argparse import ArgumentParser
from pathlib import Path
from zipfile import ZIP_DEFLATED, ZipFile, ZipInfo
import stat
from build_owner37_companion import tree,validate_tree,blob_sha,git,change_text,replace_once,json_bytes
from owner38_companion.compose import (
    BASE_SHA,DEVELOPMENT_SHA,OWNER37_COMPANION_SHA,OWNER38_DEVELOPMENT_SHA,
    OWNER37_COMMIT,OWNER37_TREE,HOST_COMMIT,HOST_TREE,base_inputs,archive,compose,index,
    require,digest,json_unique,
)
ROOT=Path(__file__).resolve().parents[1]
TOOLS=ROOT/"scripts/owner38_companion"


def build(base_path,dev37_path,companion37_path,dev38_path,dest):
    base=base_inputs(base_path,dev37_path,companion37_path)
    dev38=archive(dev38_path,OWNER38_DEVELOPMENT_SHA)
    before,after=tree(OWNER37_COMMIT,OWNER37_TREE),tree(HOST_COMMIT,HOST_TREE)
    validate_tree(base,before)
    require(set(before)<=set(after),"unexpected host source deletion")
    overlay={}
    for name,(blob,mode) in after.items():
        if before.get(name)!=(blob,mode):
            data=git("cat-file","blob",blob)
            require(blob_sha(data)==blob and (name in before or name not in base),"host source overlay conflict")
            overlay[name]=(data,mode)
    overlay["OWNER38-SUPPLEMENT.md"]=((TOOLS/"OWNER38-SUPPLEMENT.md").read_bytes(),0o644)
    change_text(base,"sign-candidate.sh",lambda t:replace_once(
        replace_once(t,"owner-reports-retry ABSOLUTE","owner-inventory|owner-inventory-retry ABSOLUTE"),
        "owner-reports-retry) seq=8;; *)","owner-inventory) seq=9;; owner-inventory-retry) seq=10;; *)"),overlay)
    change_text(base,"check_signed_input.py",lambda t:replace_once(
        replace_once(t,'"owner-reports","owner-reports-retry"))','"owner-reports","owner-inventory","owner-inventory-retry"))'),
        '"owner-reports-retry":8}[args.stage]','"owner-inventory":9,"owner-inventory-retry":10}[args.stage]'),overlay)
    policy=json_unique(base["CI-POLICY-DRAFT.json"][0])
    require(policy["workflows"][0]["head_sha"]==OWNER37_COMMIT,"unexpected old policy")
    old_sha=digest(base["CI-POLICY-DRAFT.json"][0])
    policy["workflows"][0]["head_sha"]=HOST_COMMIT
    raw=json_bytes(policy).rstrip(b"\n");overlay["CI-POLICY-DRAFT.json"]=(raw,0o644)
    overlay["HOST-SOURCE.txt"]=(f"LFC-Foundation exact host tooling commit {HOST_COMMIT}\nGit tree {HOST_TREE}\n"
      "Fresh Owner38 preparation; source overlay and exact runtime artifacts separately pinned.\n"
      "No dispatch ref is authorized. Review a separately approved exact source ref before any real CI.\n".encode(),0o644)
    change_text(base,"CI-REVIEW.md",lambda t: replace_once(replace_once(t,OWNER37_COMMIT,HOST_COMMIT),old_sha,digest(raw))
      .replace("round3-owner37-companion-20261224","UNAPPROVED-OWNER38-REF")
      .replace("resolved to the exact pinned head on 2026-12-24;\nno Actions run. Recheck the ref before any separately approved manual\nworkflow dispatch; the branch is not publication or CI authorization.",
      "is a placeholder, not an existing or authorized ref. Independently\nreview the actual exact ref before any approval or dispatch.")
      .replace("For stage 7 or an explicitly allowed stage 8, use the same exact gates, complete native receipts and separate approved publication. See OWNER37-SUPPLEMENT.md for the mutually exclusive one-shot rollback tracks. Never rearm an existing consumed plan.", "For stages 7, 9 and focus-only 10 use the same exact gates, complete native receipts and separate approved publication. Stage 8 is excluded. See OWNER38-SUPPLEMENT.md. Never rearm a consumed plan.")
      +"\nRead OWNER38-SUPPLEMENT.md; use only the fresh Owner38 policy and exact candidate, no old evidence.\n",overlay)
    change_text(base,"READ-ME-FIRST.txt",lambda t:"FRESH OWNER38 TEST PREPARATION. Read OWNER38-SUPPLEMENT.md FIRST.\n"
      "Older Owner37 instructions are historical where routes differ. Never overwrite or upgrade an existing bench in place.\n\n"+t,overlay)
    change_text(base,"START-HERE.md",lambda t:replace_once(t,"# LFC Round 3: physical TEST preparation\n",
      "# LFC Round 3: physical TEST preparation\n\n**Read OWNER38-SUPPLEMENT.md first.** Its mutually exclusive routes supersede the previous Owner37 routes. No stage 8 on this fresh Owner38 path.\n")
      .replace("**Composed Owner37 initial copy:** read OWNER37-SUPPLEMENT.md first. Choose the standard or alternate one-shot rollback track before initial setup; do not execute both on one host. This guide below retains the original stages.", "The original stages below apply only as directed by the new Owner38 route.")
      .replace("After committed sequence 6, follow OWNER37-SUPPLEMENT.md for the reviewed sequence 7 and, only on the alternate rollback track, sequence 8.", "After committed sequence 6, follow OWNER37-SUPPLEMENT.md for normal sequence 7, then OWNER38-SUPPLEMENT.md for stages 9 and focus-only 10."),overlay)
    change_text(base,"ACCEPTANCE-CHECKLIST.md",lambda t:"## Owner38 route (supersedes earlier route selection)\n\n"
      "- [ ] Standard 1/2/3/4/5/6/7/9, fault 4 only.\n- [ ] Owner38 focus 1/2/3/6/7/9/10, fault 9 only.\n"
      "- [ ] Exact current 9 or 10, original v3 anchor and frozen v2 retained.\n"
      "- [ ] No rearm; actual autonomous Pi and separately approved native tests.\n\n"+t[t.index("# Round 3 physical acceptance record"):].replace("Exact signed stage7 (or alternate stage8)", "Exact signed normal stage7"),overlay)
    change_text(base,"OWNER37-SUPPLEMENT.md",lambda t:
      "# Owner37 normal stage 7 for the fresh Owner38 kit\n\n"
      "Choose the route in OWNER38-SUPPLEMENT.md first. After committed stage 6, this stage is always normal, without a new fault plan. Stage 8 is excluded.\n\n"
      +t[t.index("## After the independently reviewed recovery profile commits sequence 6"):t.index("**Standard track:**")]
      +"Observe normal sequence 7 and original generation 6; no forced update, SSH, USB or copying. Close all bounded sessions before continuing to the new Owner38 supplement.\n",overlay)
    result=compose(base,dev38,overlay);validate_tree(result,after)
    manifest={"schema_version":1,"host_commit":HOST_COMMIT,"host_tree":HOST_TREE,
      "inputs":[BASE_SHA,DEVELOPMENT_SHA,OWNER37_COMPANION_SHA,OWNER38_DEVELOPMENT_SHA],
      "overlay":index(overlay),"final":index(result)}
    payload={"compose.py":((TOOLS/"compose.py").read_bytes(),0o644),
      "owner37_companion/compose.py":((ROOT/"scripts/owner37_companion/compose.py").read_bytes(),0o644),
      "manifest.json":(json_bytes(manifest),0o644),
      "READ-ME-FIRST.txt":(b"FRESH ADDITIVE OWNER38 TEST PREPARATION\nVerify all independent ZIP hashes before extracting this companion.\nOn regular Linux user, use python3 compose.py BASE.zip OWNER37-DEV.zip OWNER37-COMPANION.zip OWNER38-DEV.zip /absolute/NEW-directory\nRead OWNER38-SUPPLEMENT.md. No real signing, setup, CI, publication or activation.\n",0o644)}
    payload.update({"overlay/"+name:value for name,value in overlay.items()})
    with ZipFile(dest,"x",compression=ZIP_DEFLATED,compresslevel=9) as out:
        for name,(raw,mode) in sorted(payload.items()):
            entry=ZipInfo(name,(2026,12,24,0,0,0));entry.create_system=3
            entry.external_attr=(stat.S_IFREG|mode)<<16;entry.compress_type=ZIP_DEFLATED
            out.writestr(entry,raw)
    print(f"New companion {dest.name}: {dest.stat().st_size} bytes SHA-256 {digest(dest.read_bytes())}; {len(overlay)} overlay, {len(result)} final. No setup or publication.")


if __name__=="__main__":
    p=ArgumentParser(description=__doc__)
    for name in ("base","development37","companion37","development38","destination"):p.add_argument(name,type=Path)
    a=p.parse_args()
    try:build(a.base,a.development37,a.companion37,a.development38,a.destination)
    except (ValueError,OSError,KeyError,TypeError) as exc:p.exit(2,f"Companion build denied: {exc}\n")
