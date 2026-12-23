"""Local inherited purpose-specific sealed supervisor contexts; never network credentials."""
from contextlib import contextmanager
from hashlib import sha256
from pathlib import Path
import fcntl,os,stat,sys

# Linux UAPI fcntl.h values; some CPython builds omit symbolic constants.
_ADD=getattr(fcntl,"F_ADD_SEALS",1033)
_GET=getattr(fcntl,"F_GET_SEALS",1034)
_SEALS=0x0001|0x0002|0x0004|0x0008
_FIELDS={"schema_version","host_root","key_hex","host_platform","binding_sha256","manifest_sha256","lease_fd"}


@contextmanager
def _sealed_context(root,key,host,binding,release,lease_fd,*,wake=False):
    from lfc_foundation.values import encode_canonical
    from lfc_foundation.ecosystem.manifest import MAX_MANIFEST
    from lfc_foundation.release.artifacts import read_artifact
    value={"schema_version":1,"host_root":str(Path(root).resolve()),"key_hex":key.hex(),
        "host_platform":host,"binding_sha256":binding,"manifest_sha256":sha256(read_artifact(release,"manifest.json",MAX_MANIFEST)).hexdigest(),"lease_fd":lease_fd}
    if wake:value["purpose"]="bench-check"
    if sys.platform!="linux":raise ValueError("Linux sealed supervisor descriptor required")
    fd=os.memfd_create("lfc-supervised-wake" if wake else "lfc-supervised-status",os.MFD_ALLOW_SEALING|os.MFD_CLOEXEC)
    try:
        raw=encode_canonical(value)
        if len(raw)>4096 or os.write(fd,raw)!=len(raw):raise ValueError("Invalid status context")
        fcntl.fcntl(fd,_ADD,_SEALS)
        yield fd
    finally:os.close(fd)


def sealed_status_context(root,key,host,binding,release,lease_fd):
    return _sealed_context(root,key,host,binding,release,lease_fd)


def sealed_wake_context(root,key,host,binding,release,lease_fd):
    """Separate purpose-scoped local descriptor; status-only cannot queue."""
    return _sealed_context(root,key,host,binding,release,lease_fd,wake=True)


def _private(path,kind):
    info=path.lstat()
    if not kind(info.st_mode) or info.st_uid!=os.geteuid() or info.st_mode&0o077:
        raise ValueError("Private existing supervised status context required")
    return info


def _read_context(fd,release,provider_paths,*,wake=False):
    """Load only after the verified cohort's Foundation runtime is imported."""
    from lfc_foundation.config import Config
    from lfc_foundation.values import decode_canonical
    from lfc_foundation.ecosystem.engine import HostUpdater,TestHostRuntime
    from lfc_foundation.ecosystem.manifest import HOSTS,MAX_MANIFEST
    from lfc_foundation.ecosystem.transport import FixedTlsSource
    from lfc_foundation.release.artifacts import read_artifact
    from lfc_foundation.security import TlsClientPolicy
    if type(fd) is not int or fd<3 or sys.platform!="linux" or fcntl.fcntl(fd,_GET)&_SEALS!=_SEALS:
        raise ValueError("Sealed supervisor status context required")
    size=os.fstat(fd).st_size
    if not 1<=size<=4096:raise ValueError("Invalid status context length")
    try:value=decode_canonical(os.pread(fd,size,0))
    finally:os.close(fd)
    fields=_FIELDS|({"purpose"} if wake else set())
    if (type(value) is not dict or set(value)!=fields or type(value["schema_version"]) is not int
            or value["schema_version"]!=1 or (wake and value["purpose"]!="bench-check")):
        raise ValueError("Invalid status context")
    root=Path(value["host_root"])
    if not root.is_absolute() or root.resolve()!=root:raise ValueError("Noncanonical status root")
    _private(root,stat.S_ISDIR);_private(root/"releases",stat.S_ISDIR)
    for name in ("host-binding.json","state.json","update.lock","connected-session.lock"):
        _private(root/name,stat.S_ISREG)
    lease=value["lease_fd"]
    if type(lease) is not int or lease<3 or lease==fd:raise ValueError("Invalid session lease descriptor")
    info=os.fstat(lease);expected=(root/"connected-session.lock").lstat()
    if (info.st_dev,info.st_ino)!=(expected.st_dev,expected.st_ino):raise ValueError("Wrong session lease")
    fcntl.flock(lease,fcntl.LOCK_EX|fcntl.LOCK_NB)
    # The inherited file description remains open for the whole account process.
    raw=read_artifact(root,"host-binding.json",4096)
    if sha256(raw).hexdigest()!=value["binding_sha256"]:raise ValueError("Status binding changed")
    marker=decode_canonical(raw)
    key=bytes.fromhex(value["key_hex"]);host=value["host_platform"]
    if (len(key)!=32 or host not in HOSTS or marker.get("schema_version")!=1 or marker.get("profile")!="test" or
        marker.get("host_root")!=str(root) or marker.get("host")!=host or marker.get("trusted_key_sha256")!=sha256(key).hexdigest()):
        raise ValueError("Status trust binding mismatch")
    runtime=Path(marker["runtime_root"]);_private(runtime,stat.S_ISDIR);_private(runtime/"runtime-marker.json",stat.S_ISREG)
    identity=decode_canonical(read_artifact(runtime,"runtime-marker.json",2048))
    if (identity.get("profile")!="test" or identity.get("host_binding_sha256")!=value["binding_sha256"] or
        identity.get("bootstrap_manifest_sha256")!=marker.get("bootstrap_manifest_sha256")):
        raise ValueError("Status runtime binding mismatch")
    channel="bench-fixture-test"
    updater=HostUpdater(Config(profile="test"),root,FixedTlsSource("https://127.0.0.1:1",channel,TlsClientPolicy()),
                        key,channel,host,TestHostRuntime())
    with updater.locked() as locked:
        if not locked:raise ValueError("Status journal busy")
        state=updater.state()
        if state["current"] is None or state["pending"] is not None or state["blocked"]:
            raise ValueError("Committed ready session required")
        current,data=updater._existing(state["current"])
        if current.resolve()!=Path(release).resolve() or sha256(read_artifact(current,"manifest.json",MAX_MANIFEST)).hexdigest()!=value["manifest_sha256"]:
            raise ValueError("Status cohort mismatch")
        if type(provider_paths) is not dict or set(provider_paths)!={"staff-service","registration-service","website-service","owner-service"}:
            raise ValueError("Complete status provider context required")
        rows={row["id"]:row["name"] for row in data["artifacts"]}
        for lane,path in provider_paths.items():
            if Path(path).resolve()!=(current/rows[lane]).resolve():
                raise ValueError("Status provider differs from committed cohort")
    return updater,lease,value["manifest_sha256"]


def status_reader(fd,release,provider_paths):
    return _read_context(fd,release,provider_paths)[0]
