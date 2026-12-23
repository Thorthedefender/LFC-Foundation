"""Independent QR decode of both operator renderings; no live code or credentials."""
from pathlib import Path
import re
import subprocess
import tempfile
from hashlib import sha256
import sys

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/"src"))
from lfc_foundation.connector.pairing_envelope import PairingEnvelope
from native_bench.pairing_qr import matrix, svg, terminal

def main(jar):
    if sha256(jar.read_bytes()).hexdigest()!="8d8064c1636fdaef7189dd9055c7d59950a8940a12f2293956446ec3c109fd82":
        raise ValueError("Exact independently pinned ZXing decoder required.")
    with tempfile.TemporaryDirectory(prefix="lfc-qr-witness-") as temp:
        root=Path(temp);classes=root/"classes";classes.mkdir()
        subprocess.run(["java","-m","jdk.compiler/com.sun.tools.javac.Main","-Xlint:all","-Werror","-cp",str(jar),"-d",str(classes),str(ROOT/"tests/PairingQrDecodeProbe.java")],check=True,timeout=30)
        for i,client in enumerate(("windows-staff","android-attendee","android-staff")):
            # Fixed fake challenge intentionally never registered with a gateway.
            env=PairingEnvelope("https://192.168.1.143:54321","abcdef0123456789"*4,client,"XYZ_"*10+"123")
            rows=matrix(env);n=len(rows)
            rendered=svg(env)
            coords={(int(x),int(y)) for x,y in re.findall(r"M(\d+) (\d+)h1v1h-1z",rendered)}
            assert len(coords)==sum(sum(row) for row in rows)
            decoded_svg=tuple(tuple((x,y) in coords for x in range(n)) for y in range(n))
            assert decoded_svg==rows
            text=terminal(env)
            decoded_terminal=[]
            for line in text.splitlines():
                assert line.startswith("\x1b[30;47m") and line.endswith("\x1b[0m")
                cells=line[len("\x1b[30;47m"):-len("\x1b[0m")]
                assert len(cells)==n
                decoded_terminal.extend((tuple(c in "▀█" for c in cells),tuple(c in "▄█" for c in cells)))
            assert tuple(decoded_terminal[:n])==rows
            payload=root/f"vector-{i}.txt";payload.write_text(env.text(),encoding="ascii")
            for name,bitmap in (("svg",decoded_svg),("terminal",decoded_terminal[:n])):
                pixels=root/f"{name}-{i}.txt";pixels.write_text("\n".join("".join("1" if b else "0" for b in row) for row in bitmap),encoding="ascii")
                subprocess.run(["java","-cp",str(classes)+":"+str(jar),"PairingQrDecodeProbe",str(pixels),str(payload)],check=True,timeout=20)
    print("All six independent QR decode vectors (terminal and SVG, three ordinary test audiences) passed.")

if __name__=="__main__":
    main(Path(sys.argv[1]).resolve())
