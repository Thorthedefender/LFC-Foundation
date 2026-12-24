"""Host-side exact signed Reg credential feature eligibility; no provider imports."""
from .pairing_cohort import FOUNDATION

REG30="ef6d6b39f4c373c7c136a0007e4793b250b05b004c7a6f4354f1e22eb406c91d"


def eligible(reviewed):
    return reviewed["foundation"]==FOUNDATION and reviewed["providers"]["reg"]=={
        "name":"lfc-reg-system-0.1.0-dev.30.pyz","version":"0.1.0-dev.30","sha256":REG30}
