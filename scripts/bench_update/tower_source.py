"""Separate fixed, read-only Tower TEST source preparation.

No default or legacy source changes, no host activity, no release publication,
no signed trust, CI, activation or installation authority from this module.
The actual operator profile and CI integration require separate review.
"""
from dataclasses import dataclass
import json
from .github_source import Asset, BASE, MAX_INDEX, GitHubReleaseSource, SourceError, _binary, _release_index, unique

TOWER_TAG = "lfc-tower-test-approved"
TOWER_INDEX = BASE + "/tags/" + TOWER_TAG
TOWER_HOST = "linux-x86_64-cpython312"
TOWER_ROOT = "/mnt/cache/lfc-test-r4"

@dataclass(frozen=True)
class TowerPreparation:
    host_platform: str
    storage_root: str
    release_tag: str

def preparation(raw):
    """Strict inert plan, deliberately not a usable private bench profile."""
    expected = {"schema_version":1,"profile":"test","purpose":"tower-preparation-only",
                "host_platform":TOWER_HOST,"storage_root":TOWER_ROOT,
                "release_source":"tower-fixed-test","release_tag":TOWER_TAG,
                "activation_authorized":False,"ci_authorized":False,"installation_authorized":False}
    try:
        if type(raw) is not bytes or not 1 <= len(raw) <= 4096:
            raise ValueError()
        data = json.loads(raw, object_pairs_hook=unique,
                          parse_constant=lambda _: (_ for _ in ()).throw(ValueError()))
        if type(data) is not dict or set(data)!=set(expected):
            raise ValueError()
        if any(type(data[k]) is not type(v) or data[k]!=v for k,v in expected.items()):
            raise ValueError()
    except (ValueError,TypeError,UnicodeError,SourceError):
        raise SourceError("Invalid inert Tower TEST preparation") from None
    return TowerPreparation(TOWER_HOST,TOWER_ROOT,TOWER_TAG)

def tower_release_index(raw):
    return _release_index(raw,TOWER_TAG)

class TowerReleaseSource(GitHubReleaseSource):
    """Explicit fixed alternate source; never fall back to the Pi tag."""
    def __init__(self, plan):
        if type(plan) is not TowerPreparation or plan!=TowerPreparation(TOWER_HOST,TOWER_ROOT,TOWER_TAG):
            raise SourceError("Exact Tower TEST preparation required")
        super().__init__()
        self._reviewed_assets = frozenset()

    def release(self):
        self._reviewed_assets = frozenset()
        try:
            with self._open(TOWER_INDEX,"application/vnd.github+json") as response:
                if response.headers.get_content_type()!="application/json":
                    raise SourceError("Unexpected Tower release response.")
                assets = tower_release_index(_binary(response,MAX_INDEX))
                self._reviewed_assets = frozenset(assets.values())
                return assets
        except (OSError,ValueError):
            raise SourceError("Approved Tower TEST release unavailable.") from None

    def read(self, asset, limit):
        if type(asset) is not Asset or asset not in self._reviewed_assets:
            raise SourceError("Asset not in the observed Tower TEST release.")
        return super().read(asset,limit)
