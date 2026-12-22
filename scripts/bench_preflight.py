"""Read-only target hardware/ABI preflight. No installs, secrets, host identifiers or deployment."""
from pathlib import Path
import json,platform,shutil,struct,sys,sysconfig
def candidate_platform(system,machine,implementation,version,bits,build_platform,multiarch):
    """Conservatively identify userspace, never infer ABI from kernel alone."""
    if system!="Linux" or implementation!="CPython":
        return None
    if version==(3,13):
        # Only the physically observed Pi 2 ABI is introduced by this transaction.
        if (machine=="armv7l" and bits==32 and build_platform=="linux-armv7l"
                and multiarch=="arm-linux-gnueabihf"):
            return "linux-armv7-cpython313"
        return None
    if version!=(3,12):
        return None
    if (machine=="x86_64" and bits==64 and build_platform=="linux-x86_64"
            and multiarch=="x86_64-linux-gnu"):
        return "linux-x86_64-cpython312"
    if (machine=="aarch64" and bits==64 and build_platform=="linux-aarch64"
            and multiarch=="aarch64-linux-gnu"):
        return "linux-aarch64-cpython312"
    # Some 32-bit ARM Python builds run under a 64-bit kernel. Require
    # the interpreter's explicit hard-float ARM ABI and matching bitness.
    if (machine in ("armv7l","armv8l","aarch64") and bits==32
            and build_platform in ("linux-armv7l","linux-armv8l","linux-aarch64")
            and multiarch=="arm-linux-gnueabihf"):
        return "linux-armv7-cpython312"
    return None


def probe(root):
    machine=platform.machine().lower()
    implementation=platform.python_implementation()
    bits=struct.calcsize("P")*8
    build_platform=sysconfig.get_platform()
    multiarch=sysconfig.get_config_var("MULTIARCH")
    libc_name,libc_version=platform.libc_ver()
    target=candidate_platform(platform.system(),machine,implementation,sys.version_info[:2],
                              bits,build_platform,multiarch)
    board=None;ram=None
    try:board=Path("/proc/device-tree/model").read_bytes().decode("utf-8").strip("\0\r\n")[:160]
    except OSError:pass
    try:
        for line in Path("/proc/meminfo").read_text().splitlines():
            if line.startswith("MemTotal:"):ram=int(line.split()[1]);break
    except OSError:pass
    os_data={}
    try:
        for line in Path("/etc/os-release").read_text().splitlines():
            if "=" in line:
                key,value=line.split("=",1)
                if key in ("ID","VERSION_ID","PRETTY_NAME"):os_data[key]=value.strip('"')
    except OSError:pass
    deps={}
    for module in ("cryptography","cffi","pycparser"):
        try:dep=__import__(module);deps[module]=dep.__version__
        except ImportError:deps[module]="missing"
        except (OSError,AttributeError):deps[module]="unavailable"
    return {"machine":machine,"board_model":board,"os_release":os_data,"python":platform.python_version(),"python_312":implementation=="CPython" and sys.version_info[:2]==(3,12),"python_implementation":implementation,
            "python_pointer_bits":bits,"python_build_platform":build_platform,"python_multiarch":multiarch,
            "libc":{"name":libc_name or None,"version":libc_version or None},"candidate_host_platform":target,
            "memory_kib":ram,"available_disk_bytes":shutil.disk_usage(root).free,"crypto_runtime":deps,"openssl_available":shutil.which("openssl") is not None,
            "actual_target_approval":False,"notes":"Report only. Candidate userspace is not wheel compatibility. Exact libc, wheel tags and clean offline dependency tests must be checked before installation."}
if __name__=="__main__":print(json.dumps(probe(Path.cwd()),indent=2,sort_keys=True))
