"""Test exact signed native offer listener; local loopback only."""
from argparse import ArgumentParser
from pathlib import Path
from tempfile import TemporaryDirectory
from hashlib import sha256
from contextlib import ExitStack
from threading import Thread
import shutil,json
from lfc_foundation.ecosystem.lan_native_offers import exact_offers,NativeOfferBench
from lfc_foundation.ecosystem.lan_bridge import BenchBinding
from lfc_foundation.security import TlsServerPolicy
from lfc_foundation.config import Config
from native_bench.runner import make_cert
from native_bench.offer_probe import verify_offer_listener

def check(cohort,manifest,host_key,p256):
    def denied(path,m=manifest,h=host_key,p=p256):
        try:exact_offers(path,m,h,p)
        except (ValueError,OSError):return
        raise AssertionError("Unverified native offer accepted")
    denied(cohort,m="0"*64);denied(cohort,h="0"*64);denied(cohort,p="0"*64)
    original=exact_offers(cohort,manifest,host_key,p256)
    with TemporaryDirectory(prefix="lfc-lan-offer-proof-") as tmp,ExitStack() as cleanup:
        root=Path(tmp);copy=root/"cohort";shutil.copytree(cohort,copy)
        for name in ("staff-windows.offer.p256","owner-android.offer.ed25519","owner-windows.offer.json",
                     json.loads((copy/"staff-windows.offer.json").read_bytes())["name"]):
            file=copy/name;raw=file.read_bytes();file.write_bytes(bytes([raw[0]^1])+raw[1:]);denied(copy);file.write_bytes(raw)
        certkey,der,ca,private=make_cert(root,"127.0.0.1")
        server=cleanup.enter_context(NativeOfferBench(Config(profile="test"),binding=BenchBinding("127.0.0.1",("127.0.0.1",),60,True),
                                                      offers=original,tls=TlsServerPolicy(ca,private)))
        thread=Thread(target=server.serve_forever,daemon=True);thread.start()
        cleanup.callback(lambda:(server.shutdown(),thread.join(3)))
        verify_offer_listener(server,ca,json.loads((cohort/"manifest.json").read_bytes()))
    print("Pinned manifest/host/P256 trust and all tampered exact native artifacts/receipts denied before listener startup.")

if __name__=="__main__":
    p=ArgumentParser(description=__doc__);p.add_argument("cohort",type=Path);p.add_argument("--manifest",required=True);p.add_argument("--key",required=True);p.add_argument("--p256",required=True)
    a=p.parse_args();check(a.cohort.absolute(),a.manifest,a.key,a.p256)
