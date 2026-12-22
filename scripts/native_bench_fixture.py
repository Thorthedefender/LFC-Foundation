"""Signed source artifact provenance, shared synthetic native workflows and explicit private LAN fixture."""
from argparse import ArgumentParser
from pathlib import Path
from native_bench.runner import run_bench

if __name__=="__main__":
    p=ArgumentParser(description=__doc__)
    p.add_argument("--cohort",type=Path,required=True);p.add_argument("--runtime-trust",type=Path,required=True)
    p.add_argument("--manifest-sha256",required=True);p.add_argument("--trust-sha256",required=True);p.add_argument("--p256-sha256",help="Exact signed native companion public key pin; enables scoped v2 profile offers.")
    p.add_argument("--self-test",action="store_true",help="Actual providers and bridge on isolated loopback only.")
    p.add_argument("--android-jar",type=Path,help="Pinned Java client for self-test.")
    p.add_argument("--owner-jar",type=Path,help="Pinned Java owner client for self-test.")
    p.add_argument("--bind");p.add_argument("--client",action="append",default=[]);p.add_argument("--output",type=Path)
    p.add_argument("--lifetime",type=int,default=900)
    a=p.parse_args()
    if a.self_test and (a.bind or a.client or a.output):p.error("Loopback self-test does not accept LAN binding or output.")
    if not a.self_test and (not a.bind or not a.client or a.output is None):p.error("Explicit private bind/client allowlist and output required.")
    run_bench(a)
