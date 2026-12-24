"""Private selected v3 browser recovery with separate owning Staff listener."""
from pathlib import Path
from hashlib import sha256
from lfc_foundation.release.artifacts import read_artifact
from .local_staff_recovery_gateway import STAFF_SHA
from .selected_recovery_providers import REG_NAME,REG_PINS

WEBSITE_SHA="58f52f1fb47b93676131ba6d72b6ecc38cec8268106e437d0c2900bb90bd90d6"
WEBSITE_NAME="lfc-website-0.1.0-dev.38.pyz"


def validate(stores,artifact):
    import website
    if (not stores.recovery_generation or (stores.staff_artifact_sha256,stores.reg_artifact_sha256,stores.website_artifact_sha256)!=
            (STAFF_SHA,REG_PINS[REG_NAME],WEBSITE_SHA) or not isinstance(artifact,Path) or not artifact.is_absolute()
            or artifact.name!=WEBSITE_NAME or not website.__file__.startswith(str(artifact)+"/")
            or sha256(read_artifact(artifact.parent,artifact.name,64*1024*1024)).hexdigest()!=WEBSITE_SHA):
        raise ValueError("Exact reviewed selected recovery Website required")
    stores.require_lease()


def mount(stores,artifact,attendee_login,staff_login,credential_uri,provider_tls,client_tls,serve,clock):
    validate(stores,artifact)
    from staff_system.identity.local_recovery_server import BrowserRecoveryProvider,BrowserRecoveryServer
    from website.integration.local_recovery_client import LocalRecoveryClient
    from website.integration.local_recovery_login import LocalRecoveryLogin
    from website.integration.staff_recovery_client import StaffRecoveryClient
    from website.integration.staff_recovery_login import StaffRecoveryLogin

    origin=serve(BrowserRecoveryServer(BrowserRecoveryProvider(stores.staff,stores.staff_wrap_key,profile="test",clock=clock),
                                      provider_tls,profile="test"))
    return {"attendee_recovery":LocalRecoveryLogin(attendee_login,LocalRecoveryClient(credential_uri,client_tls,profile="test",clock=clock),profile="test"),
            "staff_recovery":StaffRecoveryLogin(staff_login,StaffRecoveryClient(origin,client_tls,profile="test",clock=clock),profile="test")}
