"""Child process for disposable shared owning provider fixture (no LAN bind)."""
from argparse import ArgumentParser
from pathlib import Path
from time import monotonic,sleep
from signal import signal,SIGTERM,SIGINT
import os,json

def main(args):
    root=args.root.absolute()
    if root.is_symlink() or not root.is_dir() or root.stat().st_uid!=os.geteuid() or root.stat().st_mode&0o077:
        raise ValueError("Private disposable provider root required.")
    from native_bench.providers import build_providers
    stopped=False
    def stop(*unused):
        nonlocal stopped;stopped=True
    signal(SIGTERM,stop);signal(SIGINT,stop)
    with build_providers(root,args.foundation.absolute(),args.lifetime) as state:
        path=root/"ready.json"
        fd=os.open(path,os.O_CREAT|os.O_EXCL|os.O_WRONLY,0o600)
        with os.fdopen(fd,"w") as f:json.dump(state,f);f.flush()
        end=monotonic()+args.lifetime
        while not stopped and monotonic()<end:sleep(.2)
    return 0

if __name__=="__main__":
    p=ArgumentParser(description=__doc__);p.add_argument("--root",type=Path,required=True);p.add_argument("--foundation",type=Path,required=True);p.add_argument("--lifetime",type=int,required=True)
    raise SystemExit(main(p.parse_args()))
