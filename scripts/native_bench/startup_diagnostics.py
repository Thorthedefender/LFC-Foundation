"""Report a bounded redacted provider startup location, never raw log contents."""
from pathlib import Path
import re

_FRAME = re.compile(r'^\s*File "[^"\r\n]*/([A-Za-z0-9_]{1,80}\.py)", line ([0-9]{1,6}), in [^\r\n]+$')
_EXCEPTION = re.compile(r'^([A-Za-z_][A-Za-z0-9_]{0,79}(?:Error|Exception|Exit|Interrupt))(?::|$)')


def startup_location(path: Path) -> str:
    try:
        with path.open("rb") as source:
            source.seek(max(0, path.stat().st_size - 32768))
            lines = source.read(32768).decode("utf-8", errors="replace").splitlines()
    except OSError:
        return "No startup traceback available."
    frame, kind = None, None
    for line in lines:
        match = _FRAME.fullmatch(line)
        if match:
            frame = match.groups()
        match = _EXCEPTION.match(line)
        if match:
            kind = match.group(1)
    if kind and frame:
        return f"{kind} at {frame[0]}:{frame[1]} (details redacted)."
    return "No recognized startup traceback available."
