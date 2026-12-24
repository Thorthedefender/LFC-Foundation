"""Host-side exact signed Reg credential feature eligibility; no provider imports."""
from .pairing_cohort import FOUNDATION

REG30="ef6d6b39f4c373c7c136a0007e4793b250b05b004c7a6f4354f1e22eb406c91d"


REG31="e66a2da3dbc8cfa0880ad54db241789b1c080fdbee873f660ab1cc1a0231d147"


def eligible(reviewed):
    return reviewed["foundation"]==FOUNDATION and any(reviewed["providers"]["reg"]=={
        "name":f"lfc-reg-system-0.1.0-dev.{version}.pyz","version":f"0.1.0-dev.{version}","sha256":digest}
        for version,digest in ((30,REG30),(31,REG31)))
