"""Linux parent-bound launcher for verified synthetic PYZ diagnostics only."""
from pathlib import Path
import ctypes
import os
import signal
import sys


def main():
    if len(sys.argv)<4 or not sys.argv[1].isdigit():return 2
    parent=int(sys.argv[1])
    artifact=Path(sys.argv[2])
    if parent<=1 or os.getppid()!=parent or not artifact.is_absolute() or artifact.suffix!=".pyz" or not artifact.is_file():
        return 2
    libc=ctypes.CDLL(None,use_errno=True)
    # PR_SET_PDEATHSIG, installed before checking the parent a second time.
    # If the watcher died during launch, do not leave a detached worker.
    if libc.prctl(1,int(signal.SIGTERM),0,0,0)!=0 or os.getppid()!=parent:return 2
    os.execv(sys.executable,[sys.executable,"-E",str(artifact),*sys.argv[3:]])
    return 2


if __name__=="__main__":raise SystemExit(main())
