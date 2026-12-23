"""Atomic no-replace local directory publication for Linux test tooling."""
import ctypes
import errno
import os
from pathlib import Path
import stat
import sys

from lfc_foundation.ecosystem.manifest import ReleaseError


def publish_no_replace(stage,output):
    """Publish a verified sibling directory once, never replace another entry.

    Linux renameat2(RENAME_NOREPLACE) is required. A missing syscall, unsupported
    filesystem, existing target or other failure is *not* retried with rename().
    """
    stage,output=Path(stage).absolute(),Path(output).absolute()
    try:
        if (sys.platform!="linux" or stage==output or stage.parent!=output.parent
                or stage.parent.resolve(strict=True)!=stage.parent):
            raise ReleaseError("Canonical sibling Linux publication required")
        libc=ctypes.CDLL(None,use_errno=True)
        renameat2=libc.renameat2
        renameat2.argtypes=[ctypes.c_int,ctypes.c_char_p,ctypes.c_int,ctypes.c_char_p,ctypes.c_uint]
        renameat2.restype=ctypes.c_int
        fd=os.open(stage.parent,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
        try:
            if not stat.S_ISDIR(os.stat(stage.name,dir_fd=fd,follow_symlinks=False).st_mode):
                raise ReleaseError("Verified staging directory required")
            if renameat2(fd,os.fsencode(stage.name),fd,os.fsencode(output.name),1)!=0:
                if ctypes.get_errno() in (errno.EEXIST,errno.ENOTEMPTY):
                    raise ReleaseError("Release output already exists")
                raise ReleaseError("Atomic no-replace publication unavailable")
            os.fsync(fd)
        finally:os.close(fd)
    except ReleaseError:
        raise
    except (AttributeError,OSError,RuntimeError,ValueError) as exc:
        raise ReleaseError("Atomic no-replace publication unavailable") from None
