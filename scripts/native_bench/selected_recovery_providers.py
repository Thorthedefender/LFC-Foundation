"""Own-provider recovery listeners for explicitly verified selected v3 accounts."""
from pathlib import Path
from hashlib import sha256
from lfc_foundation.release.artifacts import read_artifact
from .local_staff_recovery_gateway import STAFF_SHA
from .local_attendee_recovery_gateway import REG_PINS

REG_NAME="lfc-reg-system-0.1.0-dev.33.pyz"
STAFF_NAME="lfc-staff-system-0.1.0-dev.38.pyz"


def validate(stores,artifacts):
    import staff_system,reg_system
    if (not stores.recovery_generation or type(artifacts) is not dict or set(artifacts)!={"staff","reg"}
            or (stores.staff_artifact_sha256,stores.reg_artifact_sha256)!=(STAFF_SHA,REG_PINS[REG_NAME])):
        raise ValueError("Explicit reviewed selected recovery owning artifacts required")
    for lane,name,package,pin in (("staff",STAFF_NAME,staff_system,STAFF_SHA),("reg",REG_NAME,reg_system,REG_PINS[REG_NAME])):
        path=artifacts[lane]
        if (not isinstance(path,Path) or not path.is_absolute() or path.name!=name or
                not package.__file__.startswith(str(path)+"/") or
                sha256(read_artifact(path.parent,path.name,64*1024*1024)).hexdigest()!=pin):
            raise ValueError("Selected recovery artifact differs from exact imported provider")
    stores.require_lease()


def attendee_options(stores,artifacts,clock):
    validate(stores,artifacts)
    from reg_system.identity.local_recovery_server import LocalRecoveryProvider
    return {"recovery":LocalRecoveryProvider(stores.reg,profile="test",clock=clock)}


def staff_listener(stores,artifacts,tls,serve,clock):
    validate(stores,artifacts)
    from staff_system.identity.local_recovery_server import NativeRecoveryProvider,NativeRecoveryServer
    uri=serve(NativeRecoveryServer(NativeRecoveryProvider(stores.staff,stores.staff_wrap_key,profile="test",clock=clock),tls,profile="test"))
    return int(uri.rsplit(":",1)[1])
