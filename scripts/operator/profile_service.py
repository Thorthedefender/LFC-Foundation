"""Fixed owner-local systemd TEST watcher unit planning and typed controls.

Planning never installs/enables a unit. The operator must review and install
it in the user's own service manager. Status is process state, not release
or runtime health. The watcher retains all existing signed/CI/health gates.
"""
from dataclasses import dataclass
from hashlib import sha256
from pathlib import Path
from subprocess import run,TimeoutExpired
import os,re,stat,sys

from bench_profile import load_profile,profile_digest
from bench_update.operator_status import read_status
from lfc_foundation.ecosystem.engine import write_new
from lfc_foundation.ecosystem.manifest import ReleaseError
from lfc_foundation.release.artifacts import read_artifact

ROOT=Path(__file__).resolve().parents[2]
_SAFE_PATH=re.compile(r"/[A-Za-z0-9_./ -]+")
_STATES={"active","inactive","failed","activating","deactivating","reloading"}
_FILE_STATES={"enabled","disabled","static","enabled-runtime"}
_PROPERTIES=("LoadState","FragmentPath","DropInPaths","NeedDaemonReload","UnitFileState","ActiveState")
_SYSTEMCTL=Path("/usr/bin/systemctl")


def _safe_path(path):
    """Conservative systemd literal characters, no specifier, shell or env syntax."""
    path=Path(path).absolute()
    if not _SAFE_PATH.fullmatch(str(path)) or path.resolve(strict=True)!=path:
        raise ReleaseError("Canonical reviewed service path required")
    return str(path)


def _quote(path):
    return '"'+_safe_path(path)+'"'


def _private_directory(path):
    path=Path(_safe_path(path))
    info=path.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid!=os.geteuid() or info.st_mode&0o077:
        raise ReleaseError("Private existing local output directory required")
    return path


def _key(profile):
    key=read_artifact(profile.trusted.parent,profile.trusted.name,32)
    if len(key)!=32 or sha256(key).hexdigest()!=profile.trusted_sha:
        raise ReleaseError("Exact reviewed service trust required")
    return key


def existing_host(profile,*,allow_pending=True):
    """No implicit initial install through persistent service entrypoint."""
    status=read_status(profile.bench_root/"host",profile.bench_root/"cache",_key(profile),profile.host_platform)
    journal=status["journal"]
    if journal["current"] is None or journal["blocked"] or (not allow_pending and journal["pending"] is not None):
        raise ReleaseError("Existing verified committed TEST host required")
    return journal


@dataclass(frozen=True)
class ServicePlan:
    name:str
    profile_sha256:str
    unit:bytes


def plan(path,profile,*,require_ready=True):
    path=Path(_safe_path(path))
    digest=profile_digest(path)
    if load_profile(path,expected_sha=digest)!=profile or profile.ci_policy is None:
        raise ReleaseError("Exact private profile and reviewed CI policy required")
    if require_ready:existing_host(profile)
    # Invoke the current environment's Python executable exactly (including
    # its venv entrypoint). A venv bin/python symlink is intentional, while
    # the approved script/profile paths must be canonical. The executable
    # must be an absolute safe local path and resolve to a regular file.
    exe=Path(sys.executable).absolute()
    if not _SAFE_PATH.fullmatch(str(exe)) or not exe.resolve(strict=True).is_file():
        raise ReleaseError("Reviewed Python executable unavailable")
    name="lfc-test-bench-"+sha256(str(path).encode()).hexdigest()[:24]+".service"
    # No restart on blocked/manual-recovery; the supervisor handles polling.
    text=(
        "[Unit]\nDescription=LFC TEST bench approved-CI watcher\n"
        "After=network.target\n\n[Service]\nType=exec\n"
        "WorkingDirectory="+_safe_path(ROOT)+"\n"
        'ExecStart="'+str(exe)+'" -E '+_quote(ROOT/"scripts/operator/benchctl.py")+
        " --profile "+_quote(path)+" watch --expected-profile-sha256 "+digest+"\n"
        "Restart=no\nKillSignal=SIGINT\nKillMode=control-group\n"
        "TimeoutStopSec=120\nUMask=0077\nNoNewPrivileges=yes\n"
        "StandardOutput=journal\nStandardError=journal\n\n"
        "[Install]\nWantedBy=default.target\n"
    )
    return ServicePlan(name,digest,text.encode("ascii"))


def export(plan,directory):
    root=_private_directory(directory)
    target=root/plan.name
    write_new(target,plan.unit)  # single O_EXCL write; never overwrite
    return target


def _properties(raw):
    if type(raw) is not bytes or len(raw)>16384:raise ReleaseError("Service manager output denied")
    values={}
    for line in raw.decode("utf-8").splitlines():
        key,sep,value=line.partition("=")
        if not sep or key not in _PROPERTIES or key in values:raise ReleaseError("Unexpected service state")
        values[key]=value
    if set(values)!=set(_PROPERTIES):raise ReleaseError("Incomplete service state")
    return values


class UserService:
    """Only a byte-identical reviewed, installed user unit, no override."""
    def __init__(self,service_plan,*,runner=run,home=None):
        self.plan=service_plan;self.runner=runner
        self.directory=Path(home or Path.home())/".config/systemd/user"

    def _call(self,args,*,timeout=20):
        if not _SYSTEMCTL.is_file():raise ReleaseError("User service manager unavailable")
        result=self.runner([str(_SYSTEMCTL),"--user","--no-pager",*args],capture_output=True,timeout=timeout,check=False)
        if result.returncode!=0:raise ReleaseError("User service manager operation unavailable")
        return result.stdout

    def _verified(self):
        path=self.directory/self.plan.name
        try:
            info=path.lstat()
        except FileNotFoundError:raise ReleaseError("Reviewed user service is not installed") from None
        if (str(path)!=_safe_path(path) or not stat.S_ISREG(info.st_mode) or info.st_uid!=os.geteuid()
                or info.st_mode&0o077 or info.st_nlink!=1):
            raise ReleaseError("Private reviewed unit required")
        if read_artifact(path.parent,path.name,16384)!=self.plan.unit:
            raise ReleaseError("Installed service does not match review")
        values=_properties(self._call(["show","--all",self.plan.name,*["--property="+p for p in _PROPERTIES]]))
        if (values["LoadState"]!="loaded" or values["FragmentPath"]!=str(path)
                or values["DropInPaths"] or values["NeedDaemonReload"]!="no"
                or values["ActiveState"] not in _STATES or values["UnitFileState"] not in _FILE_STATES):
            raise ReleaseError("Effective loaded systemd unit does not match review")
        # Detect a replaced file while inspecting the service manager.
        if read_artifact(path.parent,path.name,16384)!=self.plan.unit:
            raise ReleaseError("Installed unit changed during review")
        return values

    def status(self):
        v=self._verified()
        return {"status":"reviewed-user-service","process_state":v["ActiveState"],
                "enabled":v["UnitFileState"] in ("enabled","enabled-runtime"),
                "boot_enabled":v["UnitFileState"]=="enabled","live_health_verified":False}

    def control(self,operation):
        if operation not in ("start","stop"):raise ReleaseError("Unknown TEST service control")
        state=self._verified()["ActiveState"]
        if state not in ("active","inactive","failed"):raise ReleaseError("Service transition still in progress")
        if (operation=="start" and state=="active") or (operation=="stop" and state=="inactive"):
            return self.status()
        # Return an observed process state, not a promise about activation.
        self._call([operation,"--no-block",self.plan.name])
        return self.status()


def service_command(path,profile,mode,output=None):
    # Stop/status are still useful for an already running reviewed service
    # when the host journal is pending or blocked. Start always checks host.
    reviewed=plan(path,profile,require_ready=mode in ("service-plan","service-start"))
    if mode=="service-plan":
        if output is None:raise ReleaseError("New private output directory required")
        target=export(reviewed,output)
        return {"status":"reviewed-unit-exported","name":reviewed.name,
                "profile_sha256":reviewed.profile_sha256,"unit_sha256":sha256(reviewed.unit).hexdigest(),
                "path":str(target),"installed":False,"enabled":False,"started":False}
    service=UserService(reviewed)
    if mode=="service-status":return service.status()
    if mode in ("service-start","service-stop"):return service.control(mode.removeprefix("service-"))
    raise ReleaseError("Unsupported service command")
