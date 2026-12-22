"""Offline, exact source/toolchain Windows HTTPS-only static libcurl build."""
from argparse import ArgumentParser
from hashlib import sha256
from pathlib import Path
import os,subprocess,tarfile,tempfile,shutil
STATIC_HASH="231398da633930727b4f9cc239643a311033cb74b057304665eae146ed886982"
CURL_HASH="fc2186817a3966cc99567da5d7284bcd5ed0538d654a634f666ebeeeebe4b174"
TOOLCHAIN_HASH="e7a15a49a2ea95e9f3d8a9d0cfabe5052a4b10fb4777cc54de5a8c27b64bb701"
CURL_ROOT="curl-8.24.0"
TOOLCHAIN_ROOT="llvm-mingw-20261117-ucrt-ubuntu-22.04-x86_64"
OPTIONS=("--host=x86_64-w64-mingw32 --enable-static --disable-shared --with-schannel "
         "--without-zlib --without-brotli --without-zstd --without-libpsl --without-libidn2 "
         "--without-libssh2 --without-nghttp2 --without-nghttp3 --without-ngtcp2 "
         "--disable-ftp --disable-file --disable-ldap --disable-ldaps --disable-rtsp --disable-dict "
         "--disable-telnet --disable-tftp --disable-pop3 --disable-imap --disable-smb --disable-smtp "
         "--disable-gopher --disable-mqtt --disable-websockets --disable-ipfs --disable-cookies "
         "--disable-alt-svc --disable-hsts --disable-netrc --disable-doh --disable-docs --disable-manual "
         "--disable-unix-sockets --disable-mime --disable-form-api --disable-threaded-resolver").split()
def digest(path):
    with path.open("rb") as f:
        from hashlib import file_digest
        return file_digest(f,"sha256").hexdigest()
def unpack(archive,expected,root,top):
    if digest(archive)!=expected:raise ValueError("Exact upstream archive hash mismatch")
    with tarfile.open(archive,"r:xz") as tar:
        # Python filter rejects entries escaping the new build tree.
        tar.extractall(root,filter="data")
    dest=root/top
    if not dest.is_dir() or dest.is_symlink():raise ValueError("Unexpected upstream source layout")
    return dest
def main(curl,toolchain,out):
    out=out.absolute()
    if out.exists():raise ValueError("New explicit output directory required")
    with tempfile.TemporaryDirectory(prefix="lfc-win-curl-") as temp:
        root=Path(temp);src=unpack(curl,CURL_HASH,root,CURL_ROOT);tools=unpack(toolchain,TOOLCHAIN_HASH,root,TOOLCHAIN_ROOT)
        b=tools/"bin";env=dict(os.environ,PATH=str(b)+os.pathsep+os.environ["PATH"],
            CC=str(b/"x86_64-w64-mingw32-clang"),AR=str(b/"llvm-ar"),RANLIB=str(b/"llvm-ranlib"),
            CFLAGS="-O2 -ffile-prefix-map="+str(src)+"=.",LDFLAGS="-Wl,--no-insert-timestamp")
        report=subprocess.run(["./configure",*OPTIONS],cwd=src,env=env,check=True,capture_output=True,text=True,timeout=240)
        if "enabled (Schannel)" not in report.stdout or "Protocols:        http https" not in report.stdout:raise ValueError("Unexpected TLS or protocol configuration")
        subprocess.run(["make","-C","lib","-j4"],cwd=src,env=env,check=True,capture_output=True,timeout=300)
        library=src/"lib/.libs/libcurl.a"
        if digest(library)!=STATIC_HASH:raise ValueError("Static artifact differs from exact verified build")
        out.mkdir(mode=0o700)
        shutil.copy2(library,out/"libcurl.a");shutil.copytree(src/"include/curl",out/"include/curl")
        shutil.copy2(src/"COPYING",out/"THIRD_PARTY_CURL.txt")
        (out/"build-report.txt").write_text(report.stdout)
        print("Static Schannel libcurl SHA-256:",digest(out/"libcurl.a"))
if __name__=="__main__":
    p=ArgumentParser(description=__doc__);p.add_argument("--curl",type=Path,required=True);p.add_argument("--toolchain",type=Path,required=True);p.add_argument("--output",type=Path,required=True)
    a=p.parse_args();main(a.curl,a.toolchain,a.output)
