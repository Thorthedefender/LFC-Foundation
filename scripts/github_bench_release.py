"""Stage approved signed GitHub test-bench assets. No Actions or activation."""
from argparse import ArgumentParser
from hashlib import sha256
from pathlib import Path
from threading import Event
from build import ROOT
from lfc_foundation.ecosystem.manifest import HOSTS
from lfc_foundation.release.artifacts import ReleaseError,read_artifact
from bench_update.github_source import GitHubReleaseSource,SourceError
from bench_update.cache import GitHubBenchCache
from bench_update.reports import record_safely,release_details

def main():
    p=ArgumentParser(description=__doc__)
    p.add_argument("--cache",type=Path,required=True);p.add_argument("--trusted-key",type=Path,required=True)
    p.add_argument("--trusted-key-sha256",required=True);p.add_argument("--host-platform",choices=sorted(HOSTS),required=True)
    p.add_argument("--watch",action="store_true",help="Periodic local staging checks only (15 minutes, bounded backoff).")
    args=p.parse_args();key_file=args.trusted_key.absolute()
    key=read_artifact(key_file.parent,key_file.name,32)
    if len(key)!=32 or sha256(key).hexdigest()!=args.trusted_key_sha256:raise SystemExit("Independent test trust mismatch.")
    cache=GitHubBenchCache(args.cache,GitHubReleaseSource(),key,args.host_platform)
    failures=0;stop=Event()
    def report(result,path=None):
        try:detail=release_details(cache._verified(path)) if path is not None else None
        except (ReleaseError,SourceError,OSError,ValueError):detail=None
        if not record_safely(cache.root/"reports","github-cache",cache.host,result,detail):
            print("Local update report unavailable.",flush=True)
    try:
        while True:
            try:
                status,path=cache.poll();report(status,path);print(status+((" "+path.name) if path else "")+"; activation disabled",flush=True);failures=0
                if not args.watch:return 0
                delay=900
            except (ReleaseError,SourceError,OSError,ValueError) as error:
                report("source-unavailable" if isinstance(error,(SourceError,OSError)) else "verify-denied")
                print("Approved release unavailable or denied; prior stage retained, no activation.",flush=True)
                if not args.watch:return 2
                failures=min(failures+1,3);delay=min(3600,900*2**failures)
            if stop.wait(delay):return 0
    except KeyboardInterrupt:return 0

if __name__=="__main__":raise SystemExit(main())
