"""Assemble twice with disposable pinned external keys and test ephemeral default."""
from hashlib import sha256
from pathlib import Path
from tempfile import TemporaryDirectory
import sys
import subprocess
from unittest.mock import patch

ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/"src"),str(ROOT/"scripts"),str(ROOT/"tests")]
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from lfc_foundation.ecosystem.native_p256 import public_point
from lfc_foundation.ecosystem.manifest import verify_release
from ecosystem_release import assemble,verify
from test_test_signing import write_key

HOST="linux-x86_64-cpython312"
CHANNEL="bench-fixture-test"


def deny(call):
    try:call()
    except (ValueError,OSError):return
    raise AssertionError("Unexpected stable signing admission")


def run(recipe):
    with TemporaryDirectory(prefix="lfc-stable-test-signing-") as td:
        root=Path(td);keys=root/"keys";keys.mkdir(mode=0o700)
        ed=Ed25519PrivateKey.generate();p256=ec.generate_private_key(ec.SECP256R1())
        ed_raw=ed.private_bytes_raw();p_raw=p256.private_numbers().private_value.to_bytes(32,"big")
        ed_file=write_key(keys/"ed.seed",ed_raw);p_file=write_key(keys/"p.scalar",p_raw)
        public=ed.public_key().public_bytes_raw();point=public_point(p256)
        ed_pin=sha256(public).hexdigest();p_pin=sha256(point).hexdigest()
        trust=root/"trust";trust.mkdir(mode=0o700)
        epub=trust/"ed.pub";epub.write_bytes(public)
        ppub=trust/"p256.pub";ppub.write_bytes(point)
        opts={"test_ed25519_key":ed_file,"test_ed25519_public_sha256":ed_pin,
              "test_p256_key":p_file,"test_p256_public_sha256":p_pin}
        denied=root/"denied"
        deny(lambda:assemble(recipe,denied,"development-test",HOST,1,**opts))
        deny(lambda:assemble(recipe,denied,CHANNEL,HOST,1,test_ed25519_key=ed_file))
        deny(lambda:assemble(recipe,denied,CHANNEL,HOST,1,**{**opts,"test_p256_public_sha256":"0"*64}))
        # Output/key overlap (the target itself is a private key) denies
        # before any writes; source/recipe overlap uses a local recipe copy.
        deny(lambda:assemble(recipe,ed_file,CHANNEL,HOST,1,**opts))
        local_recipe=keys/"recipe.json";local_recipe.write_bytes(recipe.read_bytes())
        deny(lambda:assemble(local_recipe,denied,CHANNEL,HOST,1,**opts))
        recipe_alias=root/"recipe-alias.json";recipe_alias.symlink_to(local_recipe)
        deny(lambda:assemble(recipe_alias,denied,CHANNEL,HOST,1,**opts))
        assert not denied.exists()
        # A competing caller creates an *empty* directory after successful
        # verify. Plain os.rename would silently replace it on Linux.
        raced=root/"raced-output";existing_inode=[]
        def verify_collision(*args,**kwargs):
            verify(*args,**kwargs)
            raced.mkdir(mode=0o700);existing_inode.append(raced.stat().st_ino)
        with patch("ecosystem_release.verify",side_effect=verify_collision):
            deny(lambda:assemble(recipe,raced,CHANNEL,HOST,1,**opts))
        assert raced.is_dir() and not any(raced.iterdir()) and raced.stat().st_ino==existing_inode[0]
        outputs=[]
        for seq in (1,2):
            out=root/f"stable-{seq}"
            subprocess.run([sys.executable,str(ROOT/"scripts/ecosystem_release.py"),"assemble","--recipe",str(recipe),
                "--output",str(out),"--sequence",str(seq),"--channel",CHANNEL,"--host-platform",HOST,
                "--test-ed25519-key",str(ed_file),"--test-ed25519-public-sha256",ed_pin,
                "--test-p256-key",str(p_file),"--test-p256-public-sha256",p_pin],check=True,timeout=60)
            verify(out,epub,CHANNEL,HOST,require_native_receipts=True,p256_key=ppub,require_p256=True)
            raw=(out/"manifest.json").read_bytes()
            assert verify_release(raw,(out/"manifest.ed25519").read_bytes(),public,channel=CHANNEL,host_platform=HOST)["sequence"]==seq
            assert (out/"test-public-key.bin").read_bytes()==public and (out/"native-p256-test-public-key.bin").read_bytes()==point
            # No private bytes or file copies (including within small metadata).
            assert not any(p.name in ("ed.seed","p.scalar") for p in out.iterdir())
            for artifact in out.iterdir():
                contents=artifact.read_bytes()
                assert ed_raw not in contents and p_raw not in contents
            outputs.append(raw)
        assert outputs[0]!=outputs[1]
        assert ed_file.read_bytes()==ed_raw and p_file.read_bytes()==p_raw
        assert ed_file.stat().st_mode&0o777==0o600 and p_file.stat().st_mode&0o777==0o600
        ephemeral=root/"ephemeral"
        assemble(recipe,ephemeral,CHANNEL,HOST,3)
        assert (ephemeral/"test-public-key.bin").read_bytes()!=public and (ephemeral/"native-p256-test-public-key.bin").read_bytes()!=point
        verify(ephemeral,ephemeral/"test-public-key.bin",CHANNEL,HOST,require_native_receipts=True,p256_key=ephemeral/"native-p256-test-public-key.bin",require_p256=True)
        print("Stable independently pinned TEST Ed25519/P-256 assembly, prior ephemeral default, and unsafe key/channel/output denial passed.")


if __name__=="__main__":run(Path(sys.argv[1]).resolve())
