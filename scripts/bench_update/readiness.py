"""Bounded host-local diagnostic readiness; never waive a semantic/TLS failure."""
import json
import os
import select
import ssl
from time import monotonic, sleep
from urllib.error import HTTPError, URLError
from urllib.request import (build_opener, HTTPRedirectHandler, HTTPSHandler, ProxyHandler)

from lfc_foundation.ecosystem.manifest import ReleaseError

STARTUP_SECONDS = 30
DOCTOR_SECONDS = 45
HEALTH_SECONDS = 15
MAX_RESPONSE = 65536
MAX_STARTUP_LINE = 8192


def read_startup(process, *, deadline, clock=monotonic):
    """Read one complete bounded UTF-8 startup announcement before deadline."""
    buffer = bytearray()
    while clock() < deadline:
        remaining = deadline - clock()
        if remaining <= 0 or not select.select([process.stdout], [], [], remaining)[0]:
            break
        chunk = os.read(process.stdout.fileno(), MAX_STARTUP_LINE + 1 - len(buffer))
        if not chunk:
            raise ReleaseError("Diagnostic process closed before startup.")
        buffer.extend(chunk)
        if len(buffer) > MAX_STARTUP_LINE:
            raise ReleaseError("Diagnostic startup announcement oversized.")
        if b"\n" in buffer:
            line, extra = bytes(buffer).split(b"\n", 1)
            if extra:
                raise ReleaseError("Unexpected extra startup output.")
            try:
                value = json.loads(line)
            except (ValueError, UnicodeError):
                raise ReleaseError("Invalid diagnostic startup announcement.") from None
            if (type(value) is not dict or value.get("host") != "127.0.0.1"
                    or type(value.get("port")) is not int or not 1 <= value["port"] <= 65535):
                raise ReleaseError("Non-loopback diagnostic endpoint.")
            return value["port"]
    raise ReleaseError("Diagnostic startup deadline.")


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def fixed_openers(cert):
    """Literal local diagnostic origins, no proxy or redirect fallback."""
    return (build_opener(ProxyHandler({}), NoRedirect()),
            build_opener(ProxyHandler({}), NoRedirect(),
                         HTTPSHandler(context=ssl.create_default_context(cafile=str(cert)))))


class TransientHealth(Exception):
    """Only bounded local connection failures are eligible for retry."""


def _transient(error):
    if isinstance(error, (ssl.SSLError, HTTPError)):
        return False
    if isinstance(error, URLError):
        error = error.reason
    return isinstance(error, (TimeoutError, ConnectionRefusedError, ConnectionResetError,
                              ConnectionAbortedError, BrokenPipeError))


def verify_endpoint(opener, url, expected, timeout):
    try:
        with opener.open(url, timeout=timeout) as response:
            raw = response.read(MAX_RESPONSE + 1)
            if response.status != 200 or len(raw) > MAX_RESPONSE:
                raise ReleaseError("Diagnostic HTTP status or size denied.")
            data = json.loads(raw)
    except Exception as error:
        if _transient(error):
            raise TransientHealth from None
        raise ReleaseError("Diagnostic TLS, HTTP or response denied.") from None
    if (type(data) is not dict or data.get("ready") is not True
            or (data.get("service"), data.get("version"), data.get("foundation_version")) != expected):
        raise ReleaseError("Diagnostic service/version/readiness mismatch.")


def bounded_health(probe, *, clock=monotonic, pause=sleep, seconds=HEALTH_SECONDS):
    """Retry only transient transport failures, then require one full pass."""
    deadline = clock() + seconds
    while clock() < deadline:
        try:
            probe(deadline)
            return clock() <= deadline
        except TransientHealth:
            remaining = deadline - clock()
            if remaining <= 0:
                return False
            pause(min(0.2, remaining))
        except (ReleaseError, OSError, ValueError, TypeError, KeyError):
            return False
    return False
