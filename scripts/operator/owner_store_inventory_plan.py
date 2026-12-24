"""Export independent reviewed registered TEST store-inventory capability; no activation."""
from hashlib import sha256
from pathlib import Path

from lfc_foundation.ecosystem.engine import write_new,sync_dir
from lfc_foundation.values import encode_canonical
from owner_diagnostics_plan import profile_scope
from owner_store_inventory_relay import prepare,require,disjoint
from profile_service import _private_directory


def export(profile,profile_sha,store_config,store_sha,cert_sha,key_path,status_config,status_sha,
           report_config,report_sha,host_sha,registered_root,registered_sha,output):
    owner,registered_org,registered_event=profile_scope(registered_root,registered_sha)
    reader,secret,tls,org,event,port=prepare(profile,profile_sha,store_config,store_sha,cert_sha,key_path,
                                           status_config,status_sha,report_config,report_sha,host_sha)
    del secret,port
    require((registered_org,registered_event)==(org,event))
    tls.context()
    output=_private_directory(output)
    roots=(output,owner,reader.profile.bench_root,Path(store_config).absolute().parent,
           Path(status_config).absolute().parent,Path(report_config).absolute().parent)
    require(all(disjoint(a,b) for i,a in enumerate(roots) for b in roots[i+1:]))
    require(profile_scope(owner,registered_sha)==(owner,org,event))
    reader.verify()
    raw=encode_canonical({"schema_version":1,"profile":"test","org_id":org,"event_id":event,
        "owner_profile_sha256":registered_sha,"bench_profile_sha256":profile_sha,
        "status_config_sha256":status_sha,"report_config_sha256":report_sha,
        "store_config_sha256":store_sha,"store_ca_sha256":cert_sha,"host_binding_sha256":host_sha})
    target=output/"owner-registered-store-inventory.json";write_new(target,raw);sync_dir(output)
    return {"status":"reviewed-registered-test-store-inventory-plan-exported","config":str(target),
            "config_sha256":sha256(raw).hexdigest(),"activated":False,"deployment_authorized":False}
