"""Independent local authenticator terminal QR decode, fixed fake seeds only."""
from pathlib import Path
from tempfile import TemporaryDirectory
from subprocess import run
from hashlib import sha256
from urllib.parse import urlsplit,parse_qs,unquote
import sys

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/"src"))
from native_bench.training_totp_qr import matrix,terminal,_uri


def main(jar):
    if sha256(jar.read_bytes()).hexdigest()!="8d8064c1636fdaef7189dd9055c7d59950a8940a12f2293956446ec3c109fd82":
        raise ValueError("Exact independently pinned ZXing decoder required")
    with TemporaryDirectory(prefix="lfc-totp-qr-witness-") as t:
        root=Path(t);classes=root/"classes";classes.mkdir()
        run(["java","-m","jdk.compiler/com.sun.tools.javac.Main","-Xlint:all","-Werror","-cp",str(jar),"-d",str(classes),str(ROOT/"tests/PairingQrDecodeProbe.java")],check=True,timeout=30)
        for i,handle in enumerate(("test-volunteer","test-registration.desk","test-"+"a"*32)):
            seed=bytes([i+1])*32;payload=_uri(handle,seed)
            parts=urlsplit(payload);q=parse_qs(parts.query,strict_parsing=True)
            assert parts.scheme=="otpauth" and parts.netloc=="totp" and unquote(parts.path)=="/LFC TEST:"+handle
            assert q["issuer"]==["LFC TEST"] and q["algorithm"]==["SHA1"] and q["digits"]==["6"] and q["period"]==["30"] and len(q["secret"][0])==52
            rows=matrix(handle,seed);decoded=[]
            for line in terminal(handle,seed).splitlines():
                assert line.startswith("\x1b[30;47m") and line.endswith("\x1b[0m")
                cells=line[len("\x1b[30;47m"):-len("\x1b[0m")]
                assert len(cells)==len(rows)
                decoded.extend((tuple(c in "▀█" for c in cells),tuple(c in "▄█" for c in cells)))
            assert tuple(decoded[:len(rows)])==rows
            pixels=root/f"pixels-{i}.txt";pixels.write_text("\n".join("".join("1" if b else "0" for b in row) for row in rows),encoding="ascii")
            expected=root/f"expected-{i}.txt";expected.write_text(payload,encoding="ascii")
            run(["java","-cp",str(classes)+":"+str(jar),"PairingQrDecodeProbe",str(pixels),str(expected)],check=True,timeout=20)
        for handle,seed in (("real-user",bytes(32)),("test-a",bytes(32)),("test-valid",bytes(31))):
            try:matrix(handle,seed)
            except ValueError:pass
            else:raise AssertionError("Unsafe training QR accepted")
    print("Three independent synthetic Staff TOTP QR decodes, exact setup fields and invalid request denial passed.")


if __name__=="__main__":main(Path(sys.argv[1]).resolve())
