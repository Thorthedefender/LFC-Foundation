"""Only the exact signed reviewed common runtime can enable native credential routes."""
from pathlib import Path
import sys,unittest
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"scripts"))
from native_bench.local_attendee_pin import eligible, REG30, REG31
from native_bench.pairing_cohort import FOUNDATION


class LocalAttendeePinTests(unittest.TestCase):
    def test_exact(self):
        row={"name":"lfc-reg-system-0.1.0-dev.30.pyz","version":"0.1.0-dev.30","sha256":REG30}
        def check(r,core=FOUNDATION):
            return eligible({"foundation":core,"providers":{"reg":r}})
        self.assertTrue(check(row))
        for changed in ({"name":"lfc-reg-system-0.1.0-dev.31.pyz"},{"version":"0.1.0-dev.31"},{"sha256":"0"*64},{"version":"0.1.0-dev.29"}):
            self.assertFalse(check({**row,**changed}))
        self.assertFalse(check(row,{}))
        next_row={"name":"lfc-reg-system-0.1.0-dev.31.pyz","version":"0.1.0-dev.31","sha256":REG31}
        self.assertTrue(check(next_row))
        self.assertFalse(check({**next_row,"sha256":REG30}))
        self.assertFalse(check({**next_row,"version":"0.1.0-dev.30"}))
