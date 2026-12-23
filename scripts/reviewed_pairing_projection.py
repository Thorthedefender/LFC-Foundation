"""Verify only signed TEST adapter metadata in a separate trusted host process.

This process cannot load the candidate providers. The account fixture child
independently stages the returned exact byte pins before importing them.
"""
from argparse import ArgumentParser
from pathlib import Path
from build import ROOT
from bench_update.reviewed_adapter import verified_projection
from lfc_foundation.values import encode_canonical


def main():
    p=ArgumentParser(description=__doc__)
    p.add_argument("--release",required=True,type=Path)
    p.add_argument("--manifest-sha256",required=True)
    p.add_argument("--trusted-key-hex",required=True)
    p.add_argument("--host-platform",required=True)
    args=p.parse_args()
    try:
        value=verified_projection(args.release,args.manifest_sha256,bytes.fromhex(args.trusted_key_hex),args.host_platform)
    except (TypeError,ValueError,OSError):return 2
    print(encode_canonical(value).decode(),flush=True)
    return 0

if __name__=="__main__":raise SystemExit(main())
