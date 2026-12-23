"""Exact current synthetic owning-domain stack through one private account origin.

Development-only. No signed production activation, old proof export, public listener,
owner operation or real user enrollment. Physical hardware acceptance remains separate.
"""
from argparse import ArgumentParser
from hashlib import sha256
from pathlib import Path
from tempfile import TemporaryDirectory
import json,select,sys,os,stat
from native_bench.providers import build_providers

PINNED={
    "staff":"0daaa0a75f244d82ba0ea52dadb724f265783fd503d97b5ab4174f9ca3b9c394",
    "reg":"89d863b0a98a5085cebd114c2ba5f95faf765045cf39dcdf6701ff8b8af7112e",
    "website":"e116ed9231fc41b4c4efbb36727f0e88451c28cb640ac83c1b397d0140b38a38",
}
FOUNDATION={
    "lfc-foundation-0.1.0-dev.55.pyz":"35ef9b1818a43ebb5d9b29f4db8536b809494fc23f6ff318ce12c5b3f6ed3836",
    "lfc-foundation-0.1.0-dev.55-shared.zip":"18145f1e1a480945081889a82a47ac33b8c9131980ea0571377fd22a715b9c8b",
}

def stage(path,digest,target):
    # Verify the actual bytes subsequently imported from the private staging root.
    limit=64*1024*1024
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    with os.fdopen(fd,"rb") as source:
        info=os.fstat(source.fileno())
        if not stat.S_ISREG(info.st_mode) or not 0<info.st_size<=limit:raise ValueError("Exact reviewed development artifact required.")
        data=source.read(limit+1);after=os.fstat(source.fileno())
        if len(data)!=info.st_size or (info.st_size,info.st_mtime_ns,info.st_ctime_ns)!=(after.st_size,after.st_mtime_ns,after.st_ctime_ns) or sha256(data).hexdigest()!=digest:
            raise ValueError("Exact reviewed development artifact required.")
    with target.open("xb") as out:out.write(data)
    return target

def export_trust(gateway,output):
    if output.exists() or output.is_symlink():raise ValueError("New public trust output directory required.")
    output.mkdir(mode=0o700)
    (output/"lfc-public-test-ca.der").write_bytes(gateway.certificate.read_bytes())
    (output/"connection.json").write_text(json.dumps({"origin":gateway.origin,"certificate_sha256":gateway.fingerprint,"profile":"synthetic-test"},indent=2)+"\n")

def menu(gateway,output):
    # Public trust bootstrap only. No code or provider secret on disk.
    export_trust(gateway,output)
    print("LFC synthetic account test — one HTTPS address:",gateway.origin,flush=True)
    print("Independent certificate SHA-256:",gateway.fingerprint,flush=True)
    print("Public Windows certificate:",output/"lfc-public-test-ca.der",flush=True)
    print("No provider credentials exported. Codes expire in 120 seconds and work once.",flush=True)
    while gateway.active():
        print("1 Windows staff | 2 Android attendee | 3 Android staff | 4 status | 0 stop",flush=True)
        while gateway.active():
            if select.select([sys.stdin],[],[],.5)[0]:break
        if not gateway.active():break
        selection=sys.stdin.readline().strip()
        if selection in ("","0"):break
        if selection=="4":print("Active:",gateway.origin,flush=True);continue
        client={"1":"windows-staff","2":"android-attendee","3":"android-staff"}.get(selection)
        if client:
            try:print("One-use",client,"code:",gateway.code(client),flush=True)
            except (ValueError,RuntimeError):print("Code unavailable or capacity reached.",flush=True)
    print("Synthetic server stopping. Public trust export contains no credentials.",flush=True)

def run(args):
    if not 60<=args.lifetime<=900:raise ValueError("Test lifetime must be 60–900 seconds.")
    if args.self_test:
        if args.bind or args.client or args.output or args.tiles:raise ValueError("Self-test uses loopback only.")
        binding=("127.0.0.1",("127.0.0.1",),args.lifetime,True)
    else:
        if args.windows_paired_probe or args.android_jar or args.android_paired_probe or not args.bind or not args.client or args.output is None or not sys.stdin.isatty() or not sys.stdout.isatty():
            raise ValueError("Explicit private bind/client allowlist, new output and interactive local terminal required.")
        binding=(args.bind,tuple(args.client),args.lifetime,False)
    with TemporaryDirectory(prefix="lfc-account-bench-") as temp:
        work=Path(temp);root=work/"providers";root.mkdir(mode=0o700)
        candidate=work/"foundation";candidate.mkdir(mode=0o700)
        for name,digest in FOUNDATION.items():stage(args.foundation/name,digest,candidate/name)
        for name,digest in PINNED.items():
            path=stage(getattr(args,name),digest,work/(name+".pyz"));sys.path.insert(0,str(path))
        with build_providers(root,candidate,args.lifetime,account_binding=binding) as state:
            if args.self_test:
                from native_bench.account_selftest import verify_gateway
                verify_gateway(state,root,windows_probe=args.windows_paired_probe,android_jar=args.android_jar,android_probe=args.android_paired_probe)
                from native_bench.account_tiles import verify_tiles
                verify_tiles(state["gateway"])
            elif args.tiles:
                from native_bench.account_tiles import run_tiles
                export_trust(state["gateway"],args.output.absolute());run_tiles(state["gateway"])
            else:menu(state["gateway"],args.output.absolute())

if __name__=="__main__":
    p=ArgumentParser(description=__doc__)
    for name in ("foundation","staff","reg","website"):p.add_argument("--"+name,type=Path,required=True)
    p.add_argument("--self-test",action="store_true");p.add_argument("--windows-paired-probe",type=Path,help="Optional local compiled C++ probe; self-test only.");p.add_argument("--android-jar",type=Path);p.add_argument("--android-paired-probe",type=Path);p.add_argument("--tiles",action="store_true",help="Onsite literal-loopback browser tiles instead of SSH menu.");p.add_argument("--bind");p.add_argument("--client",action="append",default=[])
    p.add_argument("--output",type=Path);p.add_argument("--lifetime",type=int,default=900)
    try:run(p.parse_args())
    except KeyboardInterrupt:pass
