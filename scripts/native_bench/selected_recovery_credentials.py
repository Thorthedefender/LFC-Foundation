"""Distinct sealed process context for the exact journal-selected TEST v3 cohort.

The v2 context remains strict. Credential keys derive from the independently
verified frozen v2 anchor, never the new recovery generation's backup key.
"""
from contextlib import contextmanager
from hashlib import sha256
from pathlib import Path
from time import time
import fcntl,os,sys

from .selected_credentials import SelectedCredentialStores,_lease
from .supervised_status import _ADD,_GET,_SEALS
from .pairing_cohort import FOUNDATION

_PURPOSE="selected-test-recovery-credentials-v1"
_FIELDS={"schema_version","purpose","host_root","cache_root","key_hex","host_platform",
         "binding_sha256","manifest_sha256","credential_anchor_evidence_sha256",
         "recovery_generation_evidence_sha256","lease_fd"}


def eligible(reviewed):
    from bench_update.recovery_generation_stage import V3_TARGET
    from bench_update.recovery_migration_preview import TARGET
    lanes={"staff":"staff-service","reg":"registration-service","website":"website-service","owner-service":"owner-service"}
    original={name:{"name":TARGET[lane][0],"version":V3_TARGET[lane][0],"sha256":V3_TARGET[lane][1]}
              for name,lane in lanes.items()}
    from bench_update.recovery_owner_successor_preview import PINS
    successor={**original,"owner-service":{"name":"lfc-thor-master-control-panel-0.1.0-dev.37.pyz",
                    "version":PINS["owner-service"][0],"sha256":PINS["owner-service"][1]}}
    from bench_update.recovery_owner38_preview import PINS as PINS38
    successor38={**original,"owner-service":{"name":"lfc-thor-master-control-panel-0.1.0-dev.38.pyz",
                    "version":PINS38["owner-service"][0],"sha256":PINS38["owner-service"][1]}}
    # Provider recognition alone is not authority: _selected independently
    # verifies the current journal and the authenticated exact v3 link.
    return reviewed["foundation"]==FOUNDATION and reviewed["providers"] in (original,successor,successor38)


def _selected(root,cache,key,host,binding,release,anchor,evidence,lease,provider_paths=None):
    from lfc_foundation.ecosystem.manifest import HOSTS,SHA
    from lfc_foundation.security import SecretValue
    from bench_update.operator_status import _binding,_root,_locked,_ExistingJournal
    from bench_update.persistent_runtime import private_read
    from bench_update.recovery_generation_validation import verify_committed
    from bench_update.recovery_migration_preview import _keys
    from bench_update.reviewed_adapter import verified_projection

    if (type(key) is not bytes or len(key)!=32 or host not in HOSTS or
            any(type(x) is not str or not SHA.fullmatch(x) for x in (binding,anchor,evidence))):
        raise ValueError("Independent v2 anchor and v3 evidence required")
    root,cache,release=map(_root,(root,cache,release));_lease(root,lease)
    with _locked(root/"update.lock"):
        _binding(root,cache,key,host)
        if sha256(private_read(root,"host-binding.json",4096)).hexdigest()!=binding:
            raise ValueError("Recovery credential host binding changed")
        journal=_ExistingJournal(root,key,host,clock=time);state=journal.state()
        if state["blocked"] or state["pending"] is not None or state["current"] is None:
            raise ValueError("Committed ready recovery generation required")
        current,_=journal._existing(state["current"])
        if current!=release:raise ValueError("Recovery credential release differs from current")
        proof=verify_committed(root,cache,key,host,current,anchor,evidence)
        generation,source=proof["generation"],proof["source_generation"]
        if (generation==source or not proof["committed"] or proof["pending"] or
                proof["source_anchor_evidence"]!=anchor or proof["evidence_sha256"]!=evidence):
            raise ValueError("Exact committed v3 and retained v2 anchor required")
        manifest=proof["selected_manifest_sha256"]
        reviewed=verified_projection(current,manifest,key,host)
        if not eligible(reviewed):raise ValueError("Recovery owner contracts are not reviewed")
        if provider_paths is not None:
            if type(provider_paths) is not dict or set(provider_paths)!=set(reviewed["providers"]):
                raise ValueError("Complete recovery provider context required")
            for lane,path in provider_paths.items():
                if Path(path).absolute()!=current/reviewed["providers"][lane]["name"]:
                    raise ValueError("Recovery provider differs from committed cohort")
        old=private_read(source,"backup-key.bin",32);fresh=private_read(generation,"backup-key.bin",32)
        if len(old)!=32 or len(fresh)!=32 or old==fresh:raise ValueError("Distinct verified backup custody required")
        wrap,tag,badge=_keys(old,anchor)
        return manifest,SelectedCredentialStores(_root(generation/"staff"),_root(generation/"reg"),
            SecretValue(wrap),SecretValue(tag),SecretValue(badge),root,lease,
            reviewed["providers"]["staff"]["sha256"],reviewed["providers"]["reg"]["sha256"],
            reviewed["providers"]["website"]["sha256"],
            tuple(sorted((name,row["schema_sha256"]) for name,row in proof["target_stores"].items())),
            recovery_generation=True)


@contextmanager
def sealed_recovery_credentials(root,cache,key,host,binding,release,anchor,evidence,lease_fd):
    from lfc_foundation.values import encode_canonical
    if sys.platform!="linux":raise ValueError("Linux recovery context required")
    manifest,_=_selected(root,cache,key,host,binding,release,anchor,evidence,lease_fd)
    value={"schema_version":1,"purpose":_PURPOSE,"host_root":str(Path(root).absolute()),
           "cache_root":str(Path(cache).absolute()),"key_hex":key.hex(),"host_platform":host,
           "binding_sha256":binding,"manifest_sha256":manifest,"credential_anchor_evidence_sha256":anchor,
           "recovery_generation_evidence_sha256":evidence,"lease_fd":lease_fd}
    raw=encode_canonical(value)
    fd=os.memfd_create("lfc-selected-test-recovery-credentials",os.MFD_ALLOW_SEALING|os.MFD_CLOEXEC)
    try:
        if len(raw)>4096 or os.write(fd,raw)!=len(raw):raise ValueError("Invalid recovery context")
        fcntl.fcntl(fd,_ADD,_SEALS)
        yield fd
    finally:os.close(fd)


def open_recovery_credentials(fd,release,provider_paths):
    from lfc_foundation.values import decode_canonical
    if type(fd) is not int or fd<3 or sys.platform!="linux":raise ValueError("Sealed recovery context required")
    if type(provider_paths) is not dict:raise ValueError("Complete recovery provider context required")
    try:
        if fcntl.fcntl(fd,_GET)&_SEALS!=_SEALS:raise ValueError("Sealed recovery context required")
        size=os.fstat(fd).st_size
        if not 1<=size<=4096:raise ValueError("Invalid recovery context length")
        data=decode_canonical(os.pread(fd,size,0))
    finally:os.close(fd)
    if (type(data) is not dict or set(data)!=_FIELDS or type(data["schema_version"]) is not int or
            data["schema_version"]!=1 or data["purpose"]!=_PURPOSE or data["lease_fd"]==fd):
        raise ValueError("Invalid recovery credential context")
    manifest,stores=_selected(data["host_root"],data["cache_root"],bytes.fromhex(data["key_hex"]),
        data["host_platform"],data["binding_sha256"],release,data["credential_anchor_evidence_sha256"],
        data["recovery_generation_evidence_sha256"],data["lease_fd"],provider_paths)
    if manifest!=data["manifest_sha256"]:raise ValueError("Recovery credential manifest changed")
    return stores
