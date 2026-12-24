"""Actual signed local TEST source/anchor public transfer preflight."""
from pathlib import Path
from tempfile import TemporaryDirectory
from hashlib import sha256
import sys
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/"src"),str(ROOT/"scripts")]
from ecosystem_release import assemble,verify
from provision_test_signing import provision_test_signing
from test_transfer_preflight import review
from bench_update.cache import CHANNEL

HOST="linux-armv7-cpython313"

def digest(p):return sha256(p.read_bytes()).hexdigest()

def run(source,anchor):
    with TemporaryDirectory(prefix="lfc-public-transfer-review-") as td:
        root=Path(td);keys=root/"signer"
        pins=provision_test_signing(keys,confirm_test_only=True)
        transfer=root/"public-transfer";transfer.mkdir()
        for name in ("release-ed25519.pub","native-p256.pub"):
            (transfer/name).write_bytes((keys/name).read_bytes())
        opts={"test_ed25519_key":keys/"release-ed25519.seed","test_ed25519_public_sha256":pins["ed25519_public_sha256"],
              "test_p256_key":keys/"native-p256.scalar","test_p256_public_sha256":pins["p256_public_sha256"]}
        original=transfer/"lfc-r3-source";later=transfer/"lfc-r3-anchor"
        for seq,recipe,out in ((1,source,original),(2,anchor,later)):
            assemble(recipe,out,CHANNEL,HOST,seq,**opts)
        review_pins={"source_manifest_sha256":digest(original/"manifest.json"),
                     "anchor_manifest_sha256":digest(later/"manifest.json"),
                     "ed25519_public_sha256":pins["ed25519_public_sha256"],"p256_public_sha256":pins["p256_public_sha256"]}
        # Reproduce a permissive USB-copied directory before explicit correction.
        later.chmod(0o775);before=digest(later/"manifest.json")
        result=review(transfer,review_pins)
        assert result["status"]=="input-review-required" and result["checks"]["anchor_manifest_sha256"]["observed_mode"]=="0775"
        assert later.stat().st_mode&0o777==0o775 and before==digest(later/"manifest.json")
        later.chmod(0o700)
        image={p:(p.stat().st_mode,digest(p)) for p in transfer.rglob("*") if p.is_file()}
        result=review(transfer,review_pins);assert result["status"]=="input-pins-match" and not result["signature_verified"]
        for candidate in (original,later):
            verify(candidate,transfer/"release-ed25519.pub",CHANNEL,HOST,require_native_receipts=True,p256_key=transfer/"native-p256.pub",require_p256=True)
        assert image=={p:(p.stat().st_mode,digest(p)) for p in transfer.rglob("*") if p.is_file()}
        print("PASS: actual signed local ARM313 candidates 1/2, public-only transfer, 775 denial without read/repair, independent digest review and separate full signatures/native receipts; no activation.",flush=True)

if __name__=="__main__":
    run(*(Path(p).resolve() for p in sys.argv[1:3]))
