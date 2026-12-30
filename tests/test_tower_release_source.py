"""Local source separation tests. All transport responses are in-memory."""
from email.message import Message
from hashlib import sha256
from io import BytesIO
import json
import unittest
from tempfile import TemporaryDirectory
from pathlib import Path
import sys

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/"scripts"))
from bench_update.github_source import BASE, INDEX, TAG, ASSETS, Asset, SourceError, GitHubReleaseSource, release_index, _release_index
from bench_update.tower_source import TOWER_INDEX,TOWER_TAG,TOWER_HOST,TOWER_ROOT,TowerReleaseSource,preparation,tower_release_index

def _plan(**changes):
    return json.dumps({"schema_version":1,"profile":"test","purpose":"tower-preparation-only",
                       "host_platform":TOWER_HOST,"storage_root":TOWER_ROOT,
                       "release_source":"tower-fixed-test","release_tag":TOWER_TAG,
                       "activation_authorized":False,"ci_authorized":False,"installation_authorized":False,
                       **changes}).encode()

PAYLOAD=b"fixture bytes"
def _index(tag):
    return {"id":1,"url":BASE+"/1","tag_name":tag,"draft":False,
            "assets":[{"id":i,"url":ASSETS+str(i),"name":n,"size":len(PAYLOAD),
                       "state":"uploaded","digest":"sha256:"+sha256(PAYLOAD).hexdigest()}
                      for i,n in enumerate(("manifest.json","manifest.ed25519","compatibility.json"),1)]}

class Response(BytesIO):
    status=200
    def __init__(self,raw,content):
        super().__init__(raw);self.headers=Message();self.headers["Content-Type"]=content
        self.headers["Content-Length"]=str(len(raw))

class TowerSourceTests(unittest.TestCase):
    def test_default_and_tower_parsers_are_disjoint(self):
        self.assertEqual(len(release_index(json.dumps(_index(TAG)).encode())),3)
        self.assertEqual(len(tower_release_index(json.dumps(_index(TOWER_TAG)).encode())),3)
        with self.assertRaises(SourceError):release_index(json.dumps(_index(TOWER_TAG)).encode())
        with self.assertRaises(SourceError):tower_release_index(json.dumps(_index(TAG)).encode())
        with self.assertRaises(SourceError):_release_index(json.dumps(_index("main")).encode(),"main")

    def test_preparation_is_exact_inert_record(self):
        p=preparation(_plan())
        self.assertEqual((p.host_platform,p.storage_root,p.release_tag),(TOWER_HOST,TOWER_ROOT,TOWER_TAG))
        for change in ({"host_platform":"linux-armv7-cpython313"},{"release_tag":TAG},{"storage_root":"/mnt/plex"},
                       {"activation_authorized":True},{"ci_authorized":True},{"installation_authorized":True},
                       {"schema_version":True},{"profile":"production"},{"purpose":"active"},
                       {"trusted_key":"unreviewed"},{"release_source":"legacy"}):
            with self.subTest(change=change),self.assertRaises(SourceError):preparation(_plan(**change))
        with self.assertRaises(SourceError):preparation(b'{"profile":"test","profile":"test"}')
        with self.assertRaises(SourceError):TowerReleaseSource(None)

    def test_preparation_not_usable_as_runtime_profile(self):
        # Import the local operator module without shadowing Python's operator.
        sys.path.insert(0,str(ROOT/"scripts"/"operator"))
        try:
            from bench_profile import load_profile
            from lfc_foundation.ecosystem.manifest import ReleaseError
            with TemporaryDirectory() as root:
                profile=Path(root)/"preparation.json"
                profile.write_bytes(_plan());profile.chmod(0o600)
                with self.assertRaises(ReleaseError):load_profile(profile)
                self.assertEqual(profile.read_bytes(),_plan())
        finally:
            sys.path.pop(0)

    def test_actual_fixed_urls_no_fallback(self):
        for source,url,tag in ((GitHubReleaseSource(),INDEX,TAG),(TowerReleaseSource(preparation(_plan())),TOWER_INDEX,TOWER_TAG)):
            requests=[]
            def opened(u,accept):
                requests.append((u,accept))
                return Response(json.dumps(_index(tag)).encode(),"application/json")
            source._open=opened
            self.assertEqual(len(source.release()),3)
            self.assertEqual(requests,[(url,"application/vnd.github+json")])

    def test_cross_tag_reply_clears_prior_asset_admission(self):
        source=TowerReleaseSource(preparation(_plan()));calls=[]
        def opened(url,accept):
            calls.append(url)
            tag=TOWER_TAG if len(calls)==1 else TAG
            return Response(json.dumps(_index(tag)).encode(),"application/json")
        source._open=opened
        seen=source.release()["manifest.json"]
        with self.assertRaises(SourceError):source.release()
        with self.assertRaises(SourceError):source.read(seen,100)
        self.assertEqual(calls,[TOWER_INDEX,TOWER_INDEX])

    def test_asset_bound_to_observed_tower_index(self):
        source=TowerReleaseSource(preparation(_plan()));calls=[]
        def opened(url,accept):
            calls.append(url)
            if url==TOWER_INDEX:
                return Response(json.dumps(_index(TOWER_TAG)).encode(),"application/json")
            return Response(PAYLOAD,"application/octet-stream")
        source._open=opened
        with self.assertRaises(SourceError):source.read(Asset(1,len(PAYLOAD),None),100)
        assets=source.release()
        with self.assertRaises(SourceError):source.read(Asset(9,len(PAYLOAD),None),100)
        self.assertEqual(source.read(assets["manifest.json"],100),PAYLOAD)
        self.assertEqual(calls,[TOWER_INDEX,ASSETS+"1"])

    def test_wrong_repo_draft_and_malformed_asset_denied(self):
        for change in ({"url":"https://api.github.com/repos/other/repo/releases/1"},{"draft":True},{"id":True}):
            with self.assertRaises(SourceError):tower_release_index(json.dumps({**_index(TOWER_TAG),**change}).encode())
        for field,value in (("name","../manifest"),("url","https://example.invalid/"),("digest","wrong")):
            bad=_index(TOWER_TAG);bad["assets"][0][field]=value
            with self.assertRaises(SourceError):tower_release_index(json.dumps(bad).encode())

if __name__=="__main__":
    unittest.main(verbosity=2)
