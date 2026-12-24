"""Review/export and typed local controls for the independent TEST reports relay."""
from hashlib import sha256
from pathlib import Path
import sys

from lfc_foundation.ecosystem.manifest import ReleaseError
from profile_service import ServicePlan, UserService, export, _safe_path, _quote, _SAFE_PATH
from owner_reports_relay import prepare

ROOT = Path(__file__).resolve().parents[2]


def plan(profile_path, profile_sha, report_config, report_sha, cert_sha, key_path, status_config, status_sha, host_sha, *, require_ready=True):
    # No listener, unit install, mailbox write or CI dispatch at plan time.
    reader,secret,tls,org,event,port = prepare(
        profile_path,profile_sha,report_config,report_sha,cert_sha,key_path,status_config,status_sha,host_sha,require_ready=require_ready)
    del secret,org,event,port
    tls.context()
    reader.verify()
    profile_path=Path(_safe_path(profile_path))
    report_config=Path(_safe_path(report_config))
    status_config=Path(_safe_path(status_config))
    key_path=Path(_safe_path(key_path))
    exe=Path(sys.executable).absolute()
    if not _SAFE_PATH.fullmatch(str(exe)) or not exe.resolve(strict=True).is_file():
        raise ReleaseError("Reviewed Python executable unavailable")
    name="lfc-test-owner-reports-"+sha256((str(profile_path)+"\0"+str(report_config)).encode()).hexdigest()[:24]+".service"
    unit=(
        "[Unit]\nDescription=LFC TEST independent Master redacted reports relay\n"
        "After=network.target\n\n[Service]\nType=exec\n"
        "WorkingDirectory="+_safe_path(ROOT)+"\n"
        'ExecStart="'+str(exe)+'" -E '+_quote(ROOT/"scripts/operator/benchctl.py")+
        " --profile "+_quote(profile_path)+" owner-reports-relay --expected-profile-sha256 "+profile_sha+
        " --report-config "+_quote(report_config)+" --expected-report-config-sha256 "+report_sha+
        " --report-certificate-sha256 "+cert_sha+" --report-tls-key "+_quote(key_path)+
        " --status-config "+_quote(status_config)+" --expected-status-config-sha256 "+status_sha+" --expected-host-binding-sha256 "+host_sha+"\n"
        "Restart=no\nKillSignal=SIGTERM\nKillMode=control-group\nTimeoutStopSec=20\n"
        "UMask=0077\nNoNewPrivileges=yes\nStandardOutput=journal\nStandardError=journal\n\n"
        "[Install]\nWantedBy=default.target\n"
    )
    return ServicePlan(name,profile_sha,unit.encode("ascii"))


def service_command(mode, profile_path, profile_sha, report_config, report_sha, cert_sha, key_path, status_config, status_sha, host_sha, output=None):
    if mode not in ("owner-reports-service-plan","owner-reports-service-status","owner-reports-service-start","owner-reports-service-stop"):
        raise ReleaseError("Unsupported TEST reports service operation")
    reviewed=plan(profile_path,profile_sha,report_config,report_sha,cert_sha,key_path,status_config,status_sha,host_sha,
                  require_ready=mode in ("owner-reports-service-plan","owner-reports-service-start"))
    if mode=="owner-reports-service-plan":
        if output is None:raise ReleaseError("New private output directory required")
        target=export(reviewed,output)
        return {"status":"reviewed-owner-reports-unit-exported","name":reviewed.name,"profile_sha256":profile_sha,
                "report_config_sha256":report_sha,"status_config_sha256":status_sha,"unit_sha256":sha256(reviewed.unit).hexdigest(),
                "path":str(target),"installed":False,"enabled":False,"started":False,
                "deployment_authorized":False,"github_actions_authorized":False}
    service=UserService(reviewed)
    if mode=="owner-reports-service-status":return service.status()
    return service.control(mode.removeprefix("owner-reports-service-"))
