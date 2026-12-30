"""Fixed public GitHub release asset transport for the approved test-bench tag.

No GitHub credentials, Actions dispatch, main-branch downloads, arbitrary repository,
proxy, untrusted redirect, or remote-provided trust key.
"""
from dataclasses import dataclass
from hashlib import sha256
from time import monotonic
from urllib.error import HTTPError
from urllib.parse import urlsplit
from urllib.request import Request,build_opener,HTTPRedirectHandler,HTTPSHandler,ProxyHandler
import json,re,ssl

REPO="Thorthedefender/LFC-Foundation"
TAG="lfc-bench-approved"
BASE=f"https://api.github.com/repos/{REPO}/releases"
ASSETS=f"{BASE}/assets/"
INDEX=f"{BASE}/tags/{TAG}"
NAME=re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,126}")
DIGEST=re.compile(r"sha256:[a-f0-9]{64}")
MAX_INDEX=512*1024
MAX_ASSET=64*1024*1024
CDN=frozenset(("release-assets.githubusercontent.com","objects.githubusercontent.com"))

class SourceError(RuntimeError):pass
@dataclass(frozen=True)
class Asset:
    id:int
    size:int
    digest:str|None

def unique(pairs):
    result={}
    for key,value in pairs:
        if key in result:raise SourceError("Duplicate GitHub response field.")
        result[key]=value
    return result

def _release_index(raw, expected_tag):
    # Only the two compiled, fixed TEST sources are available. No URL or
    # caller-provided arbitrary tag is accepted by the transport.
    if expected_tag not in (TAG, "lfc-tower-test-approved"):
        raise SourceError("Unknown fixed TEST release source.")
    if type(raw) is not bytes or not 0<len(raw)<=MAX_INDEX:raise SourceError("Invalid GitHub release metadata bound.")
    try:data=json.loads(raw,object_pairs_hook=unique)
    except (TypeError,ValueError,UnicodeError) as exc:raise SourceError("Invalid GitHub release metadata.") from exc
    if (type(data) is not dict or data.get("tag_name")!=expected_tag or data.get("draft") is not False
        or type(data.get("id")) is not int or data["id"]<=0 or data.get("url")!=BASE+"/"+str(data["id"])
        or type(data.get("assets")) is not list or not 3<=len(data["assets"])<=128):
        raise SourceError("Exact published approved-bench release required.")
    assets={};ids=set()
    for row in data["assets"]:
        if type(row) is not dict:raise SourceError("Invalid GitHub release asset.")
        name,asset_id,size,digest=row.get("name"),row.get("id"),row.get("size"),row.get("digest")
        if (type(name) is not str or not NAME.fullmatch(name) or name in assets or type(asset_id) is not int or asset_id<=0 or asset_id in ids
            or row.get("url")!=ASSETS+str(asset_id) or row.get("state")!="uploaded" or type(size) is not int or not 1<=size<=MAX_ASSET
            or (digest is not None and (type(digest) is not str or not DIGEST.fullmatch(digest)))):
            raise SourceError("Unexpected or duplicate GitHub release asset.")
        assets[name]=Asset(asset_id,size,digest);ids.add(asset_id)
    return assets

def release_index(raw):
    # Legacy Pi/approved source remains fixed and backwards compatible.
    return _release_index(raw, TAG)

def cdn_location(location):
    if type(location) is not str or not 1<=len(location)<=8192 or not location.isascii() or any(ord(c)<33 or ord(c)>126 for c in location):
        raise SourceError("GitHub asset redirect denied.")
    try:
        url=urlsplit(location)
        if (url.scheme!="https" or url.hostname not in CDN or url.port is not None or url.username is not None or url.password is not None
            or url.fragment or not url.path.startswith("/") or url.path.startswith("//") or "\\" in url.path):
            raise SourceError("GitHub asset redirect denied.")
    except ValueError as exc:raise SourceError("GitHub asset redirect denied.") from exc
    return location

class _NoRedirect(HTTPRedirectHandler):
    def redirect_request(self,*args,**kwargs):return None

def _binary(response,limit,exact=None):
    if response.status!=200 or response.headers.get("Content-Encoding") not in (None,"identity"):
        raise SourceError("Unexpected GitHub asset response.")
    lengths=response.headers.get_all("Content-Length") or []
    if len(lengths)>1 or (lengths and (not lengths[0].isdigit() or len(lengths[0])>9 or int(lengths[0])>limit or (exact is not None and int(lengths[0])!=exact))):
        raise SourceError("GitHub response size denied.")
    data=bytearray();deadline=monotonic()+30
    while True:
        part=response.read(min(65536,limit+1-len(data)))
        if not part:break
        data.extend(part)
        if len(data)>limit or monotonic()>deadline:raise SourceError("GitHub download bound exceeded.")
    if not data or (exact is not None and len(data)!=exact):raise SourceError("GitHub response size mismatch.")
    return bytes(data)

class GitHubReleaseSource:
    def __init__(self):
        context=ssl.create_default_context();context.minimum_version=ssl.TLSVersion.TLSv1_2
        self._opener=build_opener(ProxyHandler({}),_NoRedirect(),HTTPSHandler(context=context))
    def _open(self,url,accept):
        request=Request(url,headers={"Accept":accept,"User-Agent":"LFC-approved-bench-updater/1","X-GitHub-Api-Version":"2022-11-28"})
        return self._opener.open(request,timeout=8)
    def release(self):
        try:
            with self._open(INDEX,"application/vnd.github+json") as response:
                if response.headers.get_content_type()!="application/json":raise SourceError("Unexpected GitHub release response.")
                return release_index(_binary(response,MAX_INDEX))
        except (OSError,ValueError) as exc:raise SourceError("Approved GitHub release unavailable.") from exc
    def read(self,asset,limit):
        if type(asset) is not Asset or type(asset.id) is not int or asset.id<=0 or type(asset.size) is not int or type(limit) is not int or not 1<=asset.size<=limit<=MAX_ASSET:raise SourceError("GitHub asset bound denied.")
        url=ASSETS+str(asset.id)
        try:
            try:response=self._open(url,"application/octet-stream")
            except HTTPError as redirect:
                with redirect:
                    if redirect.code!=302 or len(redirect.headers.get_all("Location") or [])!=1:raise SourceError("GitHub asset unavailable.") from None
                    target=cdn_location(redirect.headers["Location"])
                # Explicit second request only, no credentials and no further redirects.
                response=self._open(target,"application/octet-stream")
            with response:
                if response.headers.get_content_type()=="text/html":raise SourceError("GitHub did not return binary asset.")
                data=_binary(response,limit,asset.size)
            if asset.digest is not None and asset.digest!="sha256:"+sha256(data).hexdigest():raise SourceError("GitHub asset metadata digest mismatch.")
            return data
        except (OSError,ValueError) as exc:
            # Redact CDN signed URLs, response content, headers and paths.
            raise SourceError("GitHub asset unavailable or invalid.") from None
