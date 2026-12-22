"""Bounded regular-file artifact reads from a caller-controlled candidate directory."""
from __future__ import annotations

from hashlib import sha256
import os
from pathlib import Path
import re
import stat

MAX_ARTIFACT = 64 * 1024 * 1024
_NAME = re.compile(r"[a-zA-Z0-9][a-zA-Z0-9_.-]{0,127}")


class ReleaseError(ValueError):
    """Safe local candidate failure."""


def name_ok(name: str) -> bool:
    return type(name) is str and _NAME.fullmatch(name) is not None


def read_artifact(root: Path, name: str, limit: int = MAX_ARTIFACT) -> bytes:
    if not isinstance(root, Path) or not root.is_absolute() or not name_ok(name):
        raise ReleaseError("Invalid artifact root or filename.")
    if os.name != "posix" or not hasattr(os, "O_NOFOLLOW") or os.open not in os.supports_dir_fd:
        raise ReleaseError("Secure artifact reads require POSIX file descriptors.")
    try:
        directory = os.open(root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=directory)
            try:
                before = os.fstat(fd)
                if not stat.S_ISREG(before.st_mode) or not 0 < before.st_size <= limit:
                    raise ReleaseError("Artifact must be a bounded nonempty regular file.")
                with os.fdopen(fd, "rb", closefd=False) as stream:
                    data = stream.read(limit + 1)
                after = os.fstat(fd)
                if (len(data) != before.st_size or len(data) > limit or
                        (before.st_size, before.st_mtime_ns, before.st_ctime_ns) !=
                        (after.st_size, after.st_mtime_ns, after.st_ctime_ns)):
                    raise ReleaseError("Artifact changed while reading.")
                return data
            finally:
                os.close(fd)
        finally:
            os.close(directory)
    except OSError as exc:
        raise ReleaseError("Artifact unavailable.") from exc


def describe(root: Path, names: tuple[str, ...]) -> list[dict]:
    result = []
    for name in names:
        data = read_artifact(root, name)
        result.append({"name": name, "size": len(data), "sha256": sha256(data).hexdigest()})
    return result
