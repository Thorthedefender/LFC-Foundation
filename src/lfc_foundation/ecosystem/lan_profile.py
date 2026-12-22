"""Signed, public-only enrollment instructions for a short-lived synthetic LAN bench."""
from base64 import b64decode,b64encode
from hashlib import sha256
from ipaddress import IPv4Address
from datetime import datetime,timezone
from typing import Mapping
from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes,serialization
from cryptography.hazmat.primitives.asymmetric import rsa,padding
from .lan_bridge import private_ipv4
from ..values import encode_canonical,decode_canonical,parse_id
from ..config import Config

DOMAIN=b"LFC-Native-Bench-Profile/v1\0"
UPDATE_DOMAIN=b"LFC-Native-Bench-Profile/v2\0"
PORTS=("port_attendee","port_console","port_logistics","port_offline","port_owner","port_staff_public","port_website_public")
AUDIENCES={
    "attendee-staff-android":{"port_attendee","port_console","port_offline","port_staff_public","port_website_public"},
    "staff-windows":{"port_console","port_logistics","port_offline"},
    "owner-android":{"port_owner"},"owner-windows":{"port_owner"},
}
FIELDS={"audience","badge_key","ca_sha256","device","event","expires_epoch","fixture_epoch","host","issued_epoch","org","profile","schema_version",*PORTS}
UPDATE_FIELDS={"port_update","update_channel","update_host_platform","update_host_key_id","update_manifest_sha256","update_release_id","update_public_point","update_sequence"}
MAX_ENVELOPE=16384

def _hex(value,size):
    return type(value) is str and len(value)==size and all(c in "0123456789abcdef" for c in value)

def _validate_update(row,active):
    if (type(row["port_update"]) is not int or not 1<=row["port_update"]<=65535 or row["port_update"] in active or
        row["update_channel"]!="development-test" or row["update_host_platform"]!="linux-armv7-cpython313" or
        not _hex(row["update_host_key_id"],64) or not _hex(row["update_manifest_sha256"],64) or
        not _hex(row["update_public_point"],130) or not row["update_public_point"].startswith("04") or
        type(row["update_sequence"]) is not int or not 1<=row["update_sequence"]<=2147483647):raise _deny()
    parse_id(row["update_release_id"])
    from cryptography.hazmat.primitives.asymmetric import ec
    ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(),bytes.fromhex(row["update_public_point"]))

def _deny():return ValueError("Synthetic LAN profile denied.")

def _base64(data):
    return b64encode(data).decode("ascii")

def _unbase64(data,limit):
    if type(data) is not str or not 1<=len(data)<=4*((limit+2)//3):raise _deny()
    try:raw=b64decode(data,validate=True)
    except Exception as e:raise _deny() from e
    if not 1<=len(raw)<=limit or _base64(raw)!=data:raise _deny()
    return raw

def _certificate(der,now):
    if type(der) is not bytes or not 1<=len(der)<=4096:raise _deny()
    cert=x509.load_der_x509_certificate(der)
    pub=cert.public_key()
    if not isinstance(pub,rsa.RSAPublicKey) or pub.key_size!=2048 or cert.subject!=cert.issuer:raise _deny()
    try:
        cert.verify_directly_issued_by(cert)
        if not cert.extensions.get_extension_for_class(x509.BasicConstraints).value.ca:raise _deny()
        if not cert.not_valid_before_utc<=datetime.fromtimestamp(now,timezone.utc)<cert.not_valid_after_utc:raise _deny()
        sans=cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
        if len(sans)!=1 or not isinstance(sans[0],x509.IPAddress) or not isinstance(sans[0].value,IPv4Address):raise _deny()
        host=private_ipv4(str(sans[0].value))
    except (ValueError,InvalidSignature,x509.ExtensionNotFound) as e:raise _deny() from e
    if cert.public_bytes(serialization.Encoding.DER)!=der:raise _deny()
    return pub,host

def _validate(row,der,now,audience,fingerprint):
    if (type(row) is not dict or type(row.get("schema_version")) is not int or row["schema_version"] not in (1,2) or
        set(row)!=(FIELDS if row["schema_version"]==1 else FIELDS|UPDATE_FIELDS) or row["profile"]!="test"):
        raise _deny()
    if type(audience) is not str or audience not in AUDIENCES or row["audience"]!=audience:
        raise _deny()
    if type(fingerprint) is not str or len(fingerprint)!=64 or fingerprint!=sha256(der).hexdigest() or row["ca_sha256"]!=fingerprint:raise _deny()
    if any(type(row[k]) is not int for k in ("issued_epoch","expires_epoch","fixture_epoch",*PORTS)) or type(now) is not int:raise _deny()
    start,end,fixture=row["issued_epoch"],row["expires_epoch"],row["fixture_epoch"]
    if not 0<start<=now<end<=4102444800 or end-start>1800 or not 0<fixture<=4102444800:raise _deny()
    pub,host=_certificate(der,now)
    if row["host"]!=host:raise _deny()
    for key in ("org","event","device"):parse_id(row[key])
    active=[row[k] for k in PORTS if k in AUDIENCES[audience]]
    if any(not 1<=port<=65535 for port in active) or len(set(active))!=len(active) or any(row[k]!=0 for k in PORTS if k not in AUDIENCES[audience]):raise _deny()
    if row["schema_version"]==2:_validate_update(row,active)
    if audience=="attendee-staff-android":
        key=row["badge_key"]
        if type(key) is not str or len(key)!=64 or any(c not in "0123456789abcdef" for c in key):raise _deny()
    elif row["badge_key"]!="-":raise _deny()
    return pub

def issue(config:Config,*,audience,org,event,device,ports:Mapping,fixture_epoch,issued_epoch,expires_epoch,certificate_der,key,badge_public_key=None,update=None):
    """The caller owns an ephemeral RSA test CA key; never publish or persist the key here."""
    if type(config) is not Config or config.profile!="test" or type(ports) is not dict or audience not in AUDIENCES or set(ports)!=AUDIENCES[audience] or not isinstance(key,rsa.RSAPrivateKey) or key.key_size!=2048:
        raise _deny()
    if audience=="attendee-staff-android":
        if type(badge_public_key) is not bytes or len(badge_public_key)!=32:raise _deny()
        badge=badge_public_key.hex()
    else:
        if badge_public_key is not None:raise _deny()
        badge="-"
    fingerprint=sha256(certificate_der).hexdigest();pub,host=_certificate(certificate_der,issued_epoch)
    if pub.public_numbers()!=key.public_key().public_numbers():raise _deny()
    row={"schema_version":1,"profile":"test","audience":audience,"org":org,"event":event,"device":device,
         "fixture_epoch":fixture_epoch,"issued_epoch":issued_epoch,"expires_epoch":expires_epoch,
         "host":host,"ca_sha256":fingerprint,"badge_key":badge,**{p:ports.get(p,0) for p in PORTS}}
    if update is not None:
        if type(update) is not dict or set(update)!=UPDATE_FIELDS:raise _deny()
        row.update(update);row["schema_version"]=2
    _validate(row,certificate_der,issued_epoch,audience,fingerprint)
    payload=encode_canonical(row);signature=key.sign((DOMAIN if row["schema_version"]==1 else UPDATE_DOMAIN)+payload,padding.PKCS1v15(),hashes.SHA256())
    envelope=encode_canonical({"cert":_base64(certificate_der),"payload":_base64(payload),"signature":_base64(signature)})
    if len(envelope)>MAX_ENVELOPE:raise _deny()
    return envelope,fingerprint

def verify(raw,*,audience,expected_fingerprint,now):
    """Expected certificate fingerprint must be obtained independently from the physical bench."""
    if type(raw) is not bytes or not 1<=len(raw)<=MAX_ENVELOPE:raise _deny()
    envelope=decode_canonical(raw)
    if type(envelope) is not dict or set(envelope)!={"cert","payload","signature"}:raise _deny()
    der=_unbase64(envelope["cert"],4096);payload=_unbase64(envelope["payload"],4096);signature=_unbase64(envelope["signature"],256)
    if len(signature)!=256:raise _deny()
    row=decode_canonical(payload)
    pub=_validate(row,der,now,audience,expected_fingerprint)
    try:pub.verify(signature,(DOMAIN if row["schema_version"]==1 else UPDATE_DOMAIN)+payload,padding.PKCS1v15(),hashes.SHA256())
    except InvalidSignature as e:raise _deny() from e
    return row,der
