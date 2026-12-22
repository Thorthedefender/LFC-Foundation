"""Build the actual CNG/Schannel x64 PE twice; OS execution remains a physical test."""
from argparse import ArgumentParser
from pathlib import Path
from hashlib import sha256
import struct,subprocess,tempfile
ROOT=Path(__file__).resolve().parents[1]
def main(compiler,curl):
    compiler=compiler.absolute();curl=curl.absolute();source=ROOT/"native/windows"
    if sha256((curl/"libcurl.a").read_bytes()).hexdigest()!="231398da633930727b4f9cc239643a311033cb74b057304665eae146ed886982":raise ValueError("Exact static library required")
    with tempfile.TemporaryDirectory(prefix="lfc-windows-bench-pe-") as tmp:
        work=Path(tmp);art=[]
        for label in ("first","second"):
            exe=work/(label+".exe")
            subprocess.run([str(compiler),"-std=c++20","-Wall","-Wextra","-Werror","-pedantic","-O2",
                "-DCURL_STATICLIB","-D_WIN32_WINNT=0x0A00","-static","-Wl,--no-insert-timestamp","-ffile-prefix-map="+str(ROOT)+"=.",
                "-I",str(source),"-I",str(curl/"include"),
                *[str(source/(name+".cpp")) for name in ("bench_profile","bench_profile_cng","bench_routes","bench_tls","bench_tls_curl","update_bench","update_source","update_receipt","update_stage")],
                str(ROOT/"tests/native/windows/bench_profile_test.cpp"),str(curl/"libcurl.a"),
                "-lsecur32","-lbcrypt","-lcrypt32","-lws2_32","-liphlpapi","-o",str(exe)],check=True,timeout=120,cwd=work)
            raw=exe.read_bytes();off=struct.unpack_from("<I",raw,0x3c)[0]
            assert raw[:2]==b"MZ" and raw[off:off+4]==b"PE\0\0" and struct.unpack_from("<H",raw,off+4)[0]==0x8664
            assert b"BCryptVerifySignature" in raw and b"CryptImportPublicKeyInfoEx2" in raw and b"CertCreateCertificateChainEngine" in raw
            art.append(raw)
        assert art[0]==art[1]
        print("Reproducible actual Windows x64 CNG/Schannel PE:",sha256(art[0]).hexdigest(),"; physical runtime pending.")
if __name__=="__main__":
    p=ArgumentParser(description=__doc__);p.add_argument("--compiler",type=Path,required=True);p.add_argument("--curl",type=Path,required=True);a=p.parse_args();main(a.compiler,a.curl)
