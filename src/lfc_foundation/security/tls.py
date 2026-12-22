"""Verified TLS configuration using Python/OpenSSL, with no insecure toggle."""
from __future__ import annotations
from dataclasses import dataclass
from pathlib import Path
import os
import ssl
import stat

from .errors import SecurityError
from .secrets import SecretValue


def _minimum(version,reason):
    if version=="1.3":
        if reason is not None:
            raise SecurityError("TLS_CONFIG","Compatibility reason is only for TLS 1.2.")
        return ssl.TLSVersion.TLSv1_3
    if version=="1.2" and type(reason) is str and 0<len(reason.strip())<=300 and all(ord(c)>=32 and ord(c)!=127 for c in reason):
        return ssl.TLSVersion.TLSv1_2
    raise SecurityError("TLS_CONFIG","TLS 1.3 required unless TLS 1.2 has explicit compatibility rationale.")


def _regular(path):
    if not isinstance(path,Path) or not path.is_absolute():
        raise SecurityError("TLS_CONFIG","Explicit absolute certificate path required.")
    try:
        s=path.lstat()
    except OSError as exc:
        raise SecurityError("TLS_CONFIG","Certificate file unavailable.") from exc
    if not stat.S_ISREG(s.st_mode):
        raise SecurityError("TLS_CONFIG","Certificate must be a regular nonsymlink file.")
    return str(path)


def _owner_key(path):
    filename=_regular(path)
    if os.name!="posix":
        raise SecurityError("TLS_PLATFORM","Server key permission checks need POSIX adapter.")
    try:
        s=path.lstat();parent=path.parent.lstat()
    except OSError as exc:raise SecurityError("TLS_CONFIG","Private key unavailable.") from exc
    if (s.st_uid!=os.geteuid() or s.st_mode & 0o077 or
        not stat.S_ISDIR(parent.st_mode) or parent.st_uid!=os.geteuid() or parent.st_mode & 0o022):
        raise SecurityError("TLS_PERMISSIONS","Use an owner-only key in a protected directory.")
    return filename


@dataclass(frozen=True)
class TlsClientPolicy:
    minimum_version:str="1.3"
    compatibility_reason:str|None=None
    ca_file:Path|None=None

    def context(self)->ssl.SSLContext:
        minimum=_minimum(self.minimum_version,self.compatibility_reason)
        try:
            context=ssl.create_default_context(cafile=_regular(self.ca_file) if self.ca_file is not None else None)
            context.minimum_version=minimum
            # No user-controlled trust-disable fields: verify and check hostname.
            if context.verify_mode!=ssl.CERT_REQUIRED or not context.check_hostname:
                raise SecurityError("TLS_CONFIG","Client verification must be mandatory.")
            return context
        except (ssl.SSLError,OSError,ValueError) as exc:
            raise SecurityError("TLS_CONFIG","Could not establish verified TLS policy.") from exc


@dataclass(frozen=True)
class TlsServerPolicy:
    cert_file:Path
    key_file:Path
    minimum_version:str="1.3"
    compatibility_reason:str|None=None
    client_ca_file:Path|None=None

    def context(self,*,password:SecretValue|None=None)->ssl.SSLContext:
        minimum=_minimum(self.minimum_version,self.compatibility_reason)
        if password is not None and type(password) is not SecretValue:
            raise SecurityError("TLS_CONFIG","Private-key password must use secret wrapper.")
        try:
            context=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            context.minimum_version=minimum
            context.load_cert_chain(_regular(self.cert_file),_owner_key(self.key_file),
                                    password=password.reveal_bytes() if password is not None else b'')
            if self.client_ca_file is not None:
                context.load_verify_locations(cafile=_regular(self.client_ca_file))
                context.verify_mode=ssl.CERT_REQUIRED
            return context
        except (ssl.SSLError,OSError,ValueError) as exc:
            raise SecurityError("TLS_CONFIG","Could not initialize verified server TLS.") from exc
