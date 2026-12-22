"""Read-only target hardware/ABI preflight. No installs, secrets, host identifiers or deployment."""
from pathlib import Path
import json,platform,shutil,sys
def probe(root):
    machine=platform.machine().lower();target={"x86_64":"linux-x86_64-cpython312","armv7l":"linux-armv7-cpython312","aarch64":"linux-aarch64-cpython312"}.get(machine)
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
    for module in ("cryptography","cffi"):
        try:dep=__import__(module);deps[module]=dep.__version__
        except ImportError:deps[module]="missing"
    return {"machine":machine,"board_model":board,"os_release":os_data,"python":platform.python_version(),"python_312":sys.version_info[:2]==(3,12),"candidate_host_platform":target,
            "memory_kib":ram,"available_disk_bytes":shutil.disk_usage(root).free,"crypto_runtime":deps,"openssl_available":shutil.which("openssl") is not None,
            "actual_target_approval":False,"notes":"Report only. ARM wheel/ABI support and real hardware acceptance must be checked before installation."}
if __name__=="__main__":print(json.dumps(probe(Path.cwd()),indent=2,sort_keys=True))
