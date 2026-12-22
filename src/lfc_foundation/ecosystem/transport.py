"""Bounded exact-artifact HTTPS download; test loopback only, no redirects or proxies."""
from hashlib import sha256
from pathlib import Path
import os,re,urllib.request
from time import monotonic
from ..security import TlsClientPolicy
from .manifest import CHANNELS,NAME,MAX_SIZE,MAX_MANIFEST,ReleaseError


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self,*args,**kwargs):raise ReleaseError("Update redirects denied.")


class FixedTlsSource:
    def __init__(self,origin,channel,tls):
        if type(origin) is not str or not re.fullmatch(r"https://127\.0\.0\.1:[0-9]{1,5}",origin) or not 1<=int(origin.rsplit(":",1)[1])<=65535 or channel not in CHANNELS or type(tls) is not TlsClientPolicy:
            raise ReleaseError("Explicit fixed test update HTTPS origin required.")
        self.origin,self.channel=origin,channel
        self.opener=urllib.request.build_opener(urllib.request.ProxyHandler({}),_NoRedirect(),urllib.request.HTTPSHandler(context=tls.context()))

    def _open(self,name):
        if type(name) is not str or not NAME.fullmatch(name):raise ReleaseError("Invalid update artifact name.")
        return self.opener.open(self.origin+"/"+self.channel+"/"+name,timeout=3)

    def fetch(self,name,limit):
        if type(limit) is not int or not 1<=limit<=MAX_MANIFEST:raise ReleaseError("Invalid metadata bound.")
        try:
            with self._open(name) as response:
                deadline=monotonic()+8;data=bytearray()
                while True:
                    chunk=response.read(min(8192,limit+1-len(data)))
                    if not chunk:break
                    data.extend(chunk)
                    if len(data)>limit or monotonic()>deadline:raise ReleaseError("Update metadata limit.")
                if not data:raise ReleaseError("Empty update metadata.")
                return bytes(data)
        except (OSError,ValueError) as error:raise ReleaseError("Update metadata unavailable.") from error

    def artifact(self,row,directory):
        name,size,digest=row["name"],row["size"],row["sha256"]
        if not NAME.fullmatch(name) or type(size) is not int or not 1<=size<=MAX_SIZE:raise ReleaseError("Invalid artifact metadata.")
        path=Path(directory)/name;h=sha256();count=0
        try:
            with self._open(name) as response:
                reported=response.headers.get("Content-Length")
                if reported is not None and int(reported)!=size:raise ReleaseError("Download size mismatch.")
                fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
                with os.fdopen(fd,"wb") as out:
                    deadline=monotonic()+20
                    while True:
                        chunk=response.read(min(65536,size+1-count))
                        if not chunk:break
                        count+=len(chunk)
                        if count>size or monotonic()>deadline:raise ReleaseError("Download limit.")
                        h.update(chunk);out.write(chunk)
                    out.flush();os.fsync(out.fileno())
            if count!=size or h.hexdigest()!=digest:raise ReleaseError("Download integrity mismatch.")
        except (OSError,ValueError) as error:raise ReleaseError("Update artifact unavailable or invalid.") from error
