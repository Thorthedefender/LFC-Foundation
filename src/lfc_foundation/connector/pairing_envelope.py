"""Canonical bounded QR handoff for a locally presented TEST account challenge.

The scanned object conveys proposed public trust and a one-use secret. It
does not authenticate a server or independently authorize an account; the
device must approve the trusted operator display and then verify exact TLS
and owning session scope before sending or accepting anything.
"""
from dataclasses import dataclass, field
from ipaddress import IPv4Address, IPv4Network
from urllib.parse import urlsplit
import json
import re

_PREFIX = "LFC-PAIR-TEST-1:"
_CLIENTS = frozenset(("windows-staff", "android-attendee", "android-staff"))
_NETS = tuple(IPv4Network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"))
MAX_PAIRING_TEXT = 256


def _deny():
    raise ValueError("Invalid private synthetic pairing envelope.")


def _unique(pairs):
    result = {}
    for key, val in pairs:
        if key in result:
            _deny()
        result[key] = val
    return result


@dataclass(frozen=True)
class PairingEnvelope:
    origin: str
    fingerprint: str
    client: str
    code: str = field(repr=False)

    def __post_init__(self):
        if (type(self.origin) is not str or not re.fullmatch(r"https://[0-9.]+:[1-9][0-9]{0,4}", self.origin)
                or type(self.fingerprint) is not str or not re.fullmatch(r"[0-9a-f]{64}", self.fingerprint)
                or type(self.client) is not str or self.client not in _CLIENTS
                or type(self.code) is not str or not re.fullmatch(r"[A-Za-z0-9_-]{43}", self.code)):
            _deny()
        parts = urlsplit(self.origin)
        addr = IPv4Address(parts.hostname)
        if (str(addr) != parts.hostname or not 1 <= parts.port <= 65535
                or not (addr == IPv4Address("127.0.0.1") or any(addr in n for n in _NETS))
                or self.origin != f"https://{addr}:{parts.port}"):
            _deny()

    def text(self):
        body = json.dumps({"client": self.client, "code": self.code,
                           "fingerprint": self.fingerprint, "origin": self.origin},
                          ensure_ascii=True, sort_keys=True, separators=(",", ":"))
        return _PREFIX + body

    @classmethod
    def parse(cls, raw):
        if (type(raw) is not str or not raw.isascii() or len(raw) > MAX_PAIRING_TEXT
                or not raw.startswith(_PREFIX)):
            _deny()
        try:
            obj = json.loads(raw[len(_PREFIX):], object_pairs_hook=_unique)
            if type(obj) is not dict or set(obj) != {"origin", "fingerprint", "client", "code"}:
                _deny()
            value = cls(**obj)
            if value.text() != raw:
                _deny()
            return value
        except (ValueError, TypeError, RecursionError):
            _deny()
