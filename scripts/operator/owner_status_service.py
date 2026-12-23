"""Reviewed separate local user unit for the read-only Master TEST relay."""
from hashlib import sha256
from pathlib import Path
import sys

from profile_service import ServicePlan,UserService,export,_safe_path,_quote
from owner_status_relay import prepare
from lfc_foundation.ecosystem.manifest import ReleaseError

ROOT=Path(__file__).resolve().parents[2]


def plan(profile_path,profile_sha,status_config,status_sha,cert_sha,key_path,*,require_ready=True):
    # Exact reviewed local files and TLS pair, no listener or user service installation.
    reader,secret,tls,org,event,port,recheck,origin=prepare(
        profile_path,profile_sha,status_config,status_sha,cert_sha,key_path,require_ready=require_ready)
    del reader,secret,org,event,port,origin
    tls.context()
    recheck()
    profile_path=Path(_safe_path(profile_path))
    status_config=Path(_safe_path(status_config))
    key_path=Path(_safe_path(key_path))
    exe=Path(sys.executable).absolute()
    # The Python entrypoint may intentionally be a venv symlink; the
    # exact literal path must be safe and resolve to a real executable.
    from profile_service import _SAFE_PATH
    if not _SAFE_PATH.fullmatch(str(exe)) or not exe.resolve(strict=True).is_file():
        raise ReleaseError("Reviewed Python executable unavailable")
    name="lfc-test-owner-status-"+sha256((str(profile_path)+"\0"+str(status_config)).encode()).hexdigest()[:24]+".service"
    text=(
        "[Unit]\nDescription=LFC TEST independent read-only Master status relay\n"
        "After=network.target\n\n[Service]\nType=exec\n"
        "WorkingDirectory="+_safe_path(ROOT)+"\n"
        'ExecStart="'+str(exe)+'" -E '+_quote(ROOT/"scripts/operator/benchctl.py")+
        " --profile "+_quote(profile_path)+" owner-status-relay --expected-profile-sha256 "+profile_sha+
        " --status-config "+_quote(status_config)+" --expected-status-config-sha256 "+status_sha+
        " --status-certificate-sha256 "+cert_sha+" --status-tls-key "+_quote(key_path)+"\n"
        "Restart=no\nKillSignal=SIGTERM\nKillMode=control-group\nTimeoutStopSec=20\n"
        "UMask=0077\nNoNewPrivileges=yes\nStandardOutput=journal\nStandardError=journal\n\n"
        "[Install]\nWantedBy=default.target\n"
    )
    return ServicePlan(name,profile_sha,text.encode("ascii"))


def service_command(mode,profile_path,profile_sha,status_config,status_sha,cert_sha,key_path,output=None):
    reviewed=plan(profile_path,profile_sha,status_config,status_sha,cert_sha,key_path,
                  require_ready=mode in ("owner-status-service-plan","owner-status-service-start"))
    if mode=="owner-status-service-plan":
        if output is None:raise ReleaseError("New private output directory required")
        target=export(reviewed,output)
        return {"status":"reviewed-owner-status-unit-exported","name":reviewed.name,"profile_sha256":profile_sha,
                "status_config_sha256":status_sha,"unit_sha256":sha256(reviewed.unit).hexdigest(),
                "path":str(target),"installed":False,"enabled":False,"started":False,"deployment_authorized":False}
    service=UserService(reviewed)
    if mode=="owner-status-service-status":return service.status()
    if mode in ("owner-status-service-start","owner-status-service-stop"):return service.control(mode.removeprefix("owner-status-service-"))
    raise ReleaseError("Unsupported owner status service operation")
