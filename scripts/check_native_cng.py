"""Cross-compile the actual Windows CNG verifier; does not claim OS runtime tests."""
from pathlib import Path
from argparse import ArgumentParser
from hashlib import sha256
import subprocess,tempfile,struct
ROOT=Path(__file__).resolve().parents[1]
def main(compiler):
    compiler=compiler.absolute()
    with tempfile.TemporaryDirectory(prefix="lfc-cng-pe-") as temp:
        root=Path(temp);artifacts=[]
        for label in ("first","second"):
            target=root/(label+".exe")
            subprocess.run([str(compiler),"-std=c++20","-Wall","-Wextra","-Werror","-O2","-D_WIN32_WINNT=0x0A00","-static",
                "-Wl,--no-insert-timestamp","-ffile-prefix-map="+str(ROOT)+"=.","-I",str(ROOT/"native/windows"),
                str(ROOT/"native/windows/update_receipt.cpp"),str(ROOT/"native/windows/update_cng.cpp"),str(ROOT/"native/windows/update_source.cpp"),str(ROOT/"native/windows/update_stage.cpp"),str(ROOT/"native/windows/update_winhttp.cpp"),str(ROOT/"native/windows/update_win_store.cpp"),
                str(ROOT/"tests/native/windows/update_cng_smoke.cpp"),"-lbcrypt","-lwinhttp","-ladvapi32","-lshell32","-lole32","-luuid","-o",str(target)],check=True,timeout=120,cwd=root)
            data=target.read_bytes();offset=struct.unpack_from("<I",data,0x3c)[0]
            assert data[:2]==b"MZ" and data[offset:offset+4]==b"PE\0\0" and struct.unpack_from("<H",data,offset+4)[0]==0x8664
            assert b"BCryptVerifySignature" in data and b"BCryptHashData" in data and b"WinHttpReceiveResponse" in data and b"SHGetKnownFolderPath" in data and b"FlushFileBuffers" in data
            artifacts.append(data)
        assert artifacts[0]==artifacts[1]
        print("Byte-identical actual Windows x64 CNG verifier PE:",sha256(artifacts[0]).hexdigest(),"; target OS execution pending.")
if __name__=="__main__":
    p=ArgumentParser(description=__doc__);p.add_argument("--compiler",type=Path,required=True);main(p.parse_args().compiler)
