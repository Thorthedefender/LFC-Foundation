"""Explicit allowlisted secret references; no secret log/serialization API."""
from __future__ import annotations
import os
from pathlib import Path
import re
import stat
from collections.abc import Mapping
from .errors import SecurityError

_LIMIT=16*1024
_ENV=re.compile(r"LFC_[A-Z][A-Z0-9_]{0,95}")
_PART=re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,63}")


def _file_ref(value):
    return (type(value) is str and 0<len(value)<=256 and
            all(_PART.fullmatch(part) and part not in (".","..") for part in value.split("/")))


class SecretValue:
    """Redacted wrapper: explicit reveal only. Not a memory-zeroization guarantee."""
    __slots__=("__data",)
    def __init__(self,data:bytes):
        if type(data) is not bytes or not 0<len(data)<=_LIMIT:
            raise SecurityError("SECRET_INVALID","Secret must be nonempty and within configured size.")
        self.__data=data

    def __repr__(self):return "SecretValue([REDACTED])"
    def __str__(self):return "[REDACTED]"
    def __format__(self,spec):return format("[REDACTED]",spec)
    def __reduce__(self):raise TypeError("Secret serialization prohibited.")
    def reveal_bytes(self):return self.__data
    def reveal_text(self):
        try:return self.__data.decode("utf-8")
        except UnicodeError as exc:raise SecurityError("SECRET_ENCODING","Text secret is not UTF-8.") from exc


class SecretRef:
    """Configured reference only, never its value."""
    __slots__=("_kind","_name")
    def __init__(self,kind,name):
        if not ((kind=="env" and type(name) is str and _ENV.fullmatch(name)) or (kind=="file" and _file_ref(name))):
            raise SecurityError("SECRET_REF","Invalid secret reference.")
        object.__setattr__(self,'_kind',kind);object.__setattr__(self,'_name',name)
    @property
    def kind(self):return self._kind
    @property
    def name(self):return self._name
    def __setattr__(self,name,value):raise AttributeError('Secret reference is immutable.')
    @classmethod
    def parse(cls,value):
        if type(value) is not str or ":" not in value:
            raise SecurityError("SECRET_REF","Expected configured env: or file: reference.")
        return cls(*value.split(":",1))
    def __repr__(self):return "SecretRef([REDACTED])"
    def __str__(self):return "SecretRef([REDACTED])"


class EnvironmentSecrets:
    """Read only named LFC environment values explicitly allowed by trusted configuration."""
    def __init__(self,allowed,*,environment:Mapping[str,str]|None=None):
        if type(allowed) not in (set,frozenset,tuple,list) or any(type(x) is not str or not _ENV.fullmatch(x) for x in allowed):
            raise SecurityError("SECRET_CONFIG","Invalid environment allowlist.")
        self._allowed=frozenset(allowed)
        self._environment=os.environ if environment is None else environment

    def resolve(self,ref:SecretRef):
        if type(ref) is not SecretRef or ref.kind!="env" or ref.name not in self._allowed:
            raise SecurityError("SECRET_DENIED","Secret reference not allowed.")
        try:
            value=self._environment[ref.name]
            if type(value) is not str or len(value)>_LIMIT:
                raise SecurityError("SECRET_INVALID","Invalid environment secret.")
            return SecretValue(value.encode("utf-8"))
        except (KeyError,UnicodeError) as exc:
            raise SecurityError("SECRET_UNAVAILABLE","Secret value unavailable.") from exc


def _check_dir(fd):
    s=os.fstat(fd)
    if not stat.S_ISDIR(s.st_mode) or s.st_uid!=os.geteuid() or s.st_mode & 0o022:
        raise SecurityError("SECRET_PERMISSIONS","Secret directory must be owner-controlled.")


class FileSecrets:
    """POSIX owner-only file reader rooted in authorized protected directory.

    The configured absolute root itself must be trusted by the caller. Relative
    components are opened against directory descriptors with no symlink following.
    Fail closed on platforms without the required descriptor/ownership controls.
    """
    def __init__(self,root:Path,allowed):
        if (not isinstance(root,Path) or not root.is_absolute() or type(allowed) not in (set,frozenset,tuple,list)
            or not all(_file_ref(name) for name in allowed)):
            raise SecurityError("SECRET_CONFIG","Absolute trusted root and valid file allowlist required.")
        self._root=root;self._allowed=frozenset(allowed)

    def resolve(self,ref:SecretRef):
        if type(ref) is not SecretRef or ref.kind!="file" or ref.name not in self._allowed:
            raise SecurityError("SECRET_DENIED","Secret reference not allowed.")
        if os.name!="posix" or not hasattr(os,"O_NOFOLLOW") or not hasattr(os,"O_DIRECTORY") or os.open not in os.supports_dir_fd:
            raise SecurityError("SECRET_PLATFORM","Secure file-secret adapter unavailable on this platform.")
        descriptors=[]
        directory_flags=os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW
        try:
            fd=os.open(self._root,directory_flags);descriptors.append(fd);_check_dir(fd)
            parts=ref.name.split("/")
            for part in parts[:-1]:
                fd=os.open(part,directory_flags,dir_fd=fd);descriptors.append(fd);_check_dir(fd)
            # Nonblocking prevents a named pipe from hanging before file type validation.
            fd=os.open(parts[-1],os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK,dir_fd=fd)
            descriptors.append(fd)
            s=os.fstat(fd)
            if not stat.S_ISREG(s.st_mode) or s.st_uid!=os.geteuid() or s.st_mode & 0o077 or s.st_size>_LIMIT:
                raise SecurityError("SECRET_PERMISSIONS","Secret file must be a bounded owner-only regular file.")
            data=bytearray()
            while len(data)<=_LIMIT:
                chunk=os.read(fd,min(4096,_LIMIT+1-len(data)))
                if not chunk:break
                data.extend(chunk)
            return SecretValue(bytes(data))
        except OSError as exc:
            raise SecurityError("SECRET_UNAVAILABLE","Secure secret file could not be read.") from exc
        finally:
            for fd in reversed(descriptors):
                os.close(fd)


class SecretResolver:
    def __init__(self,*,environment:EnvironmentSecrets|None=None,files:FileSecrets|None=None):
        self._environment=environment;self._files=files

    def resolve(self,ref:SecretRef):
        if type(ref) is not SecretRef:
            raise SecurityError("SECRET_REF","Invalid secret reference.")
        provider=self._environment if ref.kind=="env" else self._files if ref.kind=="file" else None
        if provider is None:
            raise SecurityError("SECRET_DENIED","Secret source unavailable.")
        return provider.resolve(ref)
