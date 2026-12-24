"""No generic same-version or source-commit owner successor admission."""
from copy import deepcopy
from pathlib import Path
import sys,unittest
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/"src"),str(ROOT/"scripts"),str(ROOT/"scripts/operator")]
from bench_update.recovery_owner38_preview import PINS,COMMITS
from bench_update.recovery_owner_successor_preview import PINS as P37,COMMITS as C37
from bench_update.recovery_owner_successor_links import exact,exact37
from bench_update.recovery_owner38_links import exact38


def manifest(pins,commits):
    return {"artifacts":[{"id":n,"version":v,"sha256":h,"source_commit":commits[n]} for n,(v,h) in pins.items()]}


class Owner38PinsTests(unittest.TestCase):
    def test_independent_exact_sets(self):
        a=manifest(P37,C37);b=manifest(PINS,COMMITS)
        self.assertTrue(exact37(a) and exact(a) and not exact38(a))
        self.assertTrue(exact38(b) and exact(b) and not exact37(b))
        self.assertEqual({k for k in PINS if PINS[k]!=P37[k]},{"owner-service","owner-windows","owner-android"})
        for field,value in (("version","0.1.0-dev.99"),("sha256","0"*64),("source_commit","0"*40)):
            bad=deepcopy(b);bad["artifacts"][-1][field]=value
            self.assertFalse(exact(bad))
        bad=deepcopy(b);bad["artifacts"].pop();self.assertFalse(exact(bad))
        bad=deepcopy(b);bad["artifacts"].append({"id":"new-owner","version":"0.1.0-dev.1","sha256":"1"*64,"source_commit":"1"*40});self.assertFalse(exact(bad))

if __name__=="__main__":unittest.main()
