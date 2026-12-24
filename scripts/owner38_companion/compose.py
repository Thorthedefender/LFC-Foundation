#!/usr/bin/env python3
"""Compose an exact, separate fresh Owner38 TEST preparation from four inputs."""
from argparse import ArgumentParser
from pathlib import Path
from owner37_companion.compose import (
    BASE_SHA, BASE_ROOT, DEVELOPMENT_SHA, HOST_COMMIT as OWNER37_COMMIT,
    HOST_TREE as OWNER37_TREE, archive, compose_data, index, json_unique,
    require, safe_name, verify_base, digest, checksums, write_new_tree,
)

OWNER37_COMPANION_SHA="d94808504fad946331c9ac8e93f2b5f4e47a5b0b5cae5567d75e7225a1587403"
OWNER38_DEVELOPMENT_SHA="2faf240c1d40846b4c2ed8f13b2a4f59ed439ef08dd6d1178dba0d3678d912e0"
HOST_COMMIT="4255d7b5f2f84273426dcdb6e8cb7a32ee49c41b"
HOST_TREE="dbd193952dc386ba41ebf39ec169ec512b06d164"
LANES={
    "owner-service":("artifacts/lfc-thor-master-control-panel-0.1.0-dev.38.pyz","0.1.0-dev.38","2cb9a5c2b4e7345f3d8e8511d187b686edc7ab9e","0e486434afd7ac719ccb95d6b1f5b396e5096caf504896b2a96525f417da9332"),
    "owner-windows":("artifacts/lfc-owner-windows-0.1.0-dev.24.exe","0.1.0-dev.24","9c816b389b52507e1818bda4835bd29914e7c071","19e4790e2d6407e073f63f5066f124d818c6d941fb93d427cb94227ed28d3cc1"),
    "owner-android":("artifacts/lfc-owner-android-0.1.0-dev.22-unsigned.apk","0.1.0-dev.22","9c816b389b52507e1818bda4835bd29914e7c071","8261abacfd541ed7253f79fd8f8bc2aeb827005578aa0d65d04a29810c2bd6e8"),
}


def base_inputs(base_path,dev37_path,companion37_path):
    base=archive(base_path,BASE_SHA,BASE_ROOT)
    dev37=archive(dev37_path,DEVELOPMENT_SHA)
    companion=archive(companion37_path,OWNER37_COMPANION_SHA)
    m=json_unique(companion["manifest.json"][0])
    require(m["schema_version"]==1 and m["base_sha256"]==BASE_SHA and m["development_sha256"]==DEVELOPMENT_SHA
            and m["host_commit"]==OWNER37_COMMIT and m["host_tree"]==OWNER37_TREE,"unexpected Owner37 manifest")
    overlay={n[len("overlay/"):]:v for n,v in companion.items() if n.startswith("overlay/")}
    require(index(overlay)==m["overlay"],"Owner37 overlay mismatch")
    result=compose_data(base,dev37,overlay)
    require(index(result)==m["final"],"Owner37 composition mismatch")
    return result


def new_recipe(base,dev38):
    recipe=json_unique(base["recipes/owner-reports.json"][0])
    require(len(recipe["components"])==12 and set(LANES)<=set(recipe["components"]),"wrong Owner37 recipe scope")
    for name,(file,version,commit,sha) in LANES.items():
        require(file in dev38 and file not in base and digest(dev38[file][0])==sha,"Owner38 artifact pin mismatch")
        recipe["components"][name]={"file":file,"version":version,"source_commit":commit,"sha256":sha}
    for name,row in recipe["components"].items():
        source=dev38 if name in LANES else base
        require(row["file"] in source and digest(source[row["file"]][0])==row["sha256"],"exact component artifact mismatch")
    return recipe


def compose(base,development,overlay):
    from json import dumps
    result=dict(base)
    require(not {v[0] for v in LANES.values()} & set(overlay),"artifact overlay denied")
    recipe=new_recipe(base,development)
    raw=(dumps(recipe,sort_keys=True,separators=(",",":"))+"\n").encode()
    result.update(overlay)
    result.update({v[0]:development[v[0]] for v in LANES.values()})
    result["recipes/owner-inventory.json"]=(raw,0o644)
    result["recipes/owner-inventory-retry.json"]=(raw,0o644)
    result["SHA256SUMS.txt"]=(checksums(result),0o644)
    verify_base(result)
    return result


def main():
    p=ArgumentParser(description=__doc__)
    for name in ("base","development37","companion37","development38","target"):
        p.add_argument(name,type=Path)
    a=p.parse_args()
    try:
        root=Path(__file__).resolve().parent
        path=root/"manifest.json"
        require(path.is_file() and not path.is_symlink() and path.stat().st_size<=524288,"invalid companion manifest")
        m=json_unique(path.read_bytes())
        require(set(m)=={"schema_version","host_commit","host_tree","inputs","overlay","final"} and m["schema_version"]==1
                and m["host_commit"]==HOST_COMMIT and m["host_tree"]==HOST_TREE and m["inputs"]==[BASE_SHA,DEVELOPMENT_SHA,OWNER37_COMPANION_SHA,OWNER38_DEVELOPMENT_SHA],"wrong exact manifest")
        overlay={}
        for name,record in m["overlay"].items():
            safe_name(name)
            v=root/"overlay"/name
            require(v.is_file() and v.resolve()==v.absolute() and v.stat().st_size<=8*1024*1024,"invalid overlay")
            require(record["mode"] in (0o644,0o755),"invalid overlay mode")
            overlay[name]=(v.read_bytes(),record["mode"])
        require(index(overlay)==m["overlay"],"overlay mismatch")
        base=base_inputs(a.base,a.development37,a.companion37)
        result=compose(base,archive(a.development38,OWNER38_DEVELOPMENT_SHA),overlay)
        require(index(result)==m["final"],"final tree differs from reviewed companion")
        write_new_tree(a.target,result)
    except (ValueError,OSError,TypeError,KeyError) as exc:
        p.exit(2,f"Preparation denied: {exc}. Do not overwrite earlier preparation.\n")
    print("New Owner38 TEST preparation composed and byte-verified. Read OWNER38-SUPPLEMENT.md before START-HERE.md. No setup or activation.")
if __name__=="__main__":main()
