"""Export a private approved registered TEST host diagnostics config, no activation."""
from base64 import b64decode,b64encode
from hashlib import sha256
from ipaddress import IPv6Address,IPv6Network
from pathlib import Path

from lfc_foundation.ecosystem.engine import write_new,sync_dir
from lfc_foundation.identity.owner_device import OwnerDevice
from lfc_foundation.values import decode_canonical,encode_canonical,parse_id
from bench_update.operator_status import _root
from bench_update.persistent_runtime import private_read
from owner_status_relay import prepare,_exact,require
from profile_service import _private_directory

ULA=IPv6Network("fc00::/7")
AUDIENCES={"windows":"lfc-owner-windows-api","android":"lfc-owner-android-api"}


def _disjoint(a,b):return a!=b and a not in b.parents and b not in a.parents


def profile_scope(path,expected):
    root=_root(Path(path).absolute())
    raw=_exact(root/"profile.json",expected,16384,private=True)
    value=decode_canonical(raw)
    require(type(value) is dict and set(value)=={"schema_version","profile","actor","subject","org","event","devices"}
            and type(value["schema_version"]) is int and value["schema_version"]==1 and value["profile"]=="test"
            and type(value["devices"]) is list and 2<=len(value["devices"])<=32)
    actor,subject,org,event=(parse_id(value[k]) for k in ("actor","subject","org","event"))
    ids=set();keys=set();peers=set();clients=set()
    for item in value["devices"]:
        require(type(item) is dict and set(item)=={"client","device","ipv6","spki_b64"}
                and type(item["client"]) is str and item["client"] in AUDIENCES
                and type(item["spki_b64"]) is str and len(item["spki_b64"])<=344)
        raw_key=b64decode(item["spki_b64"],validate=True)
        require(b64encode(raw_key).decode("ascii")==item["spki_b64"])
        row=OwnerDevice(item["device"],actor,AUDIENCES[item["client"]],item["ipv6"],raw_key)
        require(row.device_id not in ids and row.fingerprint not in keys and row.ipv6 not in peers
                and IPv6Address(row.ipv6) in ULA and row.ipv6==item["ipv6"])
        ids.add(row.device_id);keys.add(row.fingerprint);peers.add(row.ipv6);clients.add(item["client"])
    require(clients==set(AUDIENCES) and [row["device"] for row in value["devices"]]==sorted(ids))
    return root,org,event


def export(profile,profile_sha,status_config,status_sha,cert_sha,key_path,registered_root,registered_sha,output):
    owner,registered_org,registered_event=profile_scope(registered_root,registered_sha)
    reader,secret,tls,org,event,port,recheck,origin=prepare(profile,profile_sha,status_config,status_sha,cert_sha,key_path)
    del secret,port,origin
    require((registered_org,registered_event)==(org,event))
    tls.context()
    host=_root(reader.profile.bench_root/"host")
    output=_private_directory(output)
    status_root=Path(status_config).absolute().parent
    for a,b in ((output,host),(output,owner),(output,status_root),(host,owner),(host,status_root),(owner,status_root)):
        require(_disjoint(a,b))
    # No credential data or paths to private keys leave the plan.
    marker=private_read(host,"host-binding.json",4096)
    require(reader.report()["status"]=="available")
    recheck()
    require(profile_scope(owner,registered_sha)==(owner,org,event)
            and private_read(host,"host-binding.json",4096)==marker)
    raw=encode_canonical({"schema_version":1,"profile":"test","org_id":org,"event_id":event,
        "owner_profile_sha256":registered_sha,"status_config_sha256":status_sha,"status_ca_sha256":cert_sha,
        "host_root":str(host),"host_binding_sha256":sha256(marker).hexdigest()})
    target=output/"owner-registered-diagnostics.json"
    write_new(target,raw);sync_dir(output)
    return {"status":"reviewed-registered-test-diagnostics-plan-exported","config":str(target),
        "config_sha256":sha256(raw).hexdigest(),"activated":False,"deployment_authorized":False}
