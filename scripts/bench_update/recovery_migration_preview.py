"""Copy-only selected Staff18/Reg13 → Staff19/Reg14 recovery rehearsal.

This does not stage a generation, modify the journal, mount new listeners,
or authorize activation. The next reviewed stage must authenticate a complete
signed candidate and retain the v2 credential derivation anchor separately
from its new independently generated backup key.
"""
from contextlib import contextmanager
from dataclasses import dataclass,field
from hashlib import sha256
from hmac import digest as hmac_digest,compare_digest
from pathlib import Path
from tempfile import TemporaryDirectory
from time import time
import json,subprocess,sys

from lfc_foundation.ecosystem.bench import SERVICES
from lfc_foundation.ecosystem.engine import write_new
from lfc_foundation.release.artifacts import read_artifact
from lfc_foundation.security import SecretValue
from lfc_foundation.values import decode_canonical,encode_canonical,parse_id,parse_timestamp
from .credential_generation_validation import verify_committed
from .credential_migration_preview import _pins,_review_copy
from .migration_generation import store_state
from .migration_preview import _check,_digest,_snapshot
from .operator_status import _binding,_ExistingJournal,_locked,_root
from .persistent_runtime import CONFIG,private_read
from .local_bootstrap import require_no_local_bootstrap

SOURCE={
    "foundation-core":("0.1.0-dev.65","b3e72c21090a9852e17a48b9a8ca8f65694b5616e54a7134ebee353ef0babfe1"),
    "foundation-shared":("0.1.0-dev.65","af000cbf2aa62a6a3c876aabf6d8627789a939cc8aab72aee8a9061b9972be63"),
    "foundation-legacy-core":("0.1.0-dev.18","3d7fed1818023b65822916550f2f2d982a778fd0f3fe56d5b3a673f453676999"),
    "foundation-legacy-shared":("0.1.0-dev.18","8a494a29863d56667c82d8b5f9e93d4c8cfb8758b339cb8e64c7cf1c14a4ffe3"),
    "staff-service":("0.1.0-dev.37","c603aeecd4aa15263044a796564a23b0b38d6178b24e0a851d27d2f3f2f8d267"),
    "registration-service":("0.1.0-dev.31","e66a2da3dbc8cfa0880ad54db241789b1c080fdbee873f660ab1cc1a0231d147"),
    "website-service":("0.1.0-dev.36","5733b5d6c07a25dd70172bff20006ada884666896dd608fecfe70b4f2e20defe"),
    "owner-service":("0.1.0-dev.34","34ee15a2a7357620c544c4403d8ba9f285455ce01723f704a4126a9511353050"),
    "staff-windows":("0.1.0-dev.32","a535bebf18e57a982849df52c09b5386ff60b1f0c1849cf4323bd80b939e9ca5"),
    "attendee-staff-android":("0.1.0-dev.27","1f15d21ed31cf9e480336f30bb92e14ce51e551c33ac3307619221c7483005f5"),
    "owner-windows":("0.1.0-dev.22","8f0469058950efcb438f10af6636a1cb558830d47d34b096dba200baf08fa909"),
    "owner-android":("0.1.0-dev.20","e8425d2a96fc660021dfb7eba6ce45172acb50880425bb347052a3e132b17005"),
}
TARGET={
    "foundation-core":("lfc-foundation-0.1.0-dev.65.pyz",SOURCE["foundation-core"][1]),
    "foundation-shared":("lfc-foundation-0.1.0-dev.65-shared.zip",SOURCE["foundation-shared"][1]),
    "staff-service":("lfc-staff-system-0.1.0-dev.38.pyz","6d81f43d742adba5e2be0f1b81be92aefc3da5a3e93061abc143dfb9dbd8f098"),
    "registration-service":("lfc-reg-system-0.1.0-dev.33.pyz","6f5046944b8f0b03282319618c74092c641c57fd52c471688fd85f05eb46d862"),
    "website-service":("lfc-website-0.1.0-dev.38.pyz","58f52f1fb47b93676131ba6d72b6ecc38cec8268106e437d0c2900bb90bd90d6"),
    "owner-service":("lfc-thor-master-control-panel-0.1.0-dev.36.pyz","7e0dc411a061d459d7eef93b7ad9fa96ea377bedf3681eee3acde0c235179649"),
}
STAFF_TABLES={"staff_local_recovery_codes","staff_local_recovery_events"}
REG_TABLES={"attendee_local_recovery_codes","attendee_local_recovery_events"}
STORES={store:owner for owner,_,store in SERVICES.values() if store}


@dataclass(frozen=True)
class _Copy:
    root:Path=field(repr=False)
    artifacts:Path=field(repr=False)
    wrap:SecretValue=field(repr=False)
    tag:SecretValue=field(repr=False)
    badge:SecretValue=field(repr=False)
    report:dict
    recheck:object=field(repr=False)


def _keys(raw,anchor):
    # Identical to selected_credentials._selected at the immutable v2
    # anchor. Never derive account keys from a proposed generation digest.
    prk=hmac_digest(bytes.fromhex(anchor),raw,"sha256")
    return tuple(hmac_digest(prk,context+b"\x01","sha256") for context in (
        b"LFC TEST selected staff TOTP wrapping v1",
        b"LFC TEST selected training plan integrity v1",
        b"LFC TEST selected training badge signing v1"))


def _plan(generation,tag):
    from native_bench.selected_training import PLAN,IDS,_tag
    raw=private_read(generation,PLAN,8192);value=decode_canonical(raw)
    _check(type(value) is dict and set(value)=={"plan","tag"} and type(value["tag"]) is str)
    plan=value["plan"]
    _check(type(plan) is dict and set(plan)==set(IDS)|{"schema_version","profile","start","end","shift_start","shift_end"}
           and type(plan["schema_version"]) is int and plan["schema_version"]==1 and plan["profile"]=="test"
           and len({parse_id(plan[name]) for name in IDS})==len(IDS)
           and parse_timestamp(plan["start"])<parse_timestamp(plan["shift_start"])<parse_timestamp(plan["shift_end"])<parse_timestamp(plan["end"])
           and compare_digest(value["tag"],_tag(tag,plan)))
    return PLAN,raw


@contextmanager
def _reviewed_copies(root,cache,key,host,artifacts,expected_current,anchor_evidence,*,clock=time):
    """Internal local rehearsal context. Report contains only fixed digests.

    The private copied DBs and derived synthetic keys cannot leave this
    temporary directory via the public preview. Test witnesses can exercise
    the copies under both existing locks; the source is never writable here.
    """
    _check(type(key) is bytes and len(key)==32)
    root,cache,artifacts=map(_root,(root,cache,artifacts))
    _check(all(a!=b and a not in b.parents and b not in a.parents for a,b in
               ((root,cache),(root,artifacts),(cache,artifacts))))
    with _locked(root/"connected-session.lock"),_locked(root/"update.lock"):
        require_no_local_bootstrap(root);_binding(root,cache,key,host)
        journal=_ExistingJournal(root,key,host,clock);state=journal.state()
        _check(state["current"] is not None and state["pending"] is None and not state["blocked"])
        current,manifest=journal._existing(state["current"]);_pins(manifest,SOURCE)
        _check(set(r["id"] for r in manifest["artifacts"])==set(SOURCE))
        proof=verify_committed(root,cache,key,host,current,anchor_evidence,clock=clock)
        _check(proof["committed"] and not proof["pending"] and proof["selected_manifest_sha256"]==expected_current)
        gen=proof["generation"]
        source_metadata=((root,"state.json",8192),(root,"host-binding.json",4096),
                         (gen,"runtime-marker.json",2048),(gen,"generation-evidence.json",8192),
                         (gen,"backup-key.bin",32),(gen,"test-config.json",1024))
        snapshots={(p,n):private_read(p,n,size) for p,n,size in source_metadata}
        backup=snapshots[gen,"backup-key.bin"]
        _check(len(backup)==32 and snapshots[gen,"test-config.json"]==CONFIG and _digest(snapshots[gen,"generation-evidence.json"])==anchor_evidence)
        wrap,tag,badge=_keys(backup,anchor_evidence)
        name,plan_raw=_plan(gen,tag)
        old_schemas={n:r["schema_sha256"] for n,r in proof["target_stores"].items()}
        originals={n:_snapshot(gen,n,owner,old_schemas[n]) for n,owner in STORES.items()}
        source=store_state(originals,old_schemas)
        _check(_digest(encode_canonical({n:[r["schema_sha256"],r["store_sha256"]] for n,r in source.items()}))==proof["selected_continuity"])
        with TemporaryDirectory(prefix="lfc-recovery-copy-preview-",dir="/tmp") as td:
            work=Path(td);release=work/"artifacts";release.mkdir(mode=0o700)
            rows={}
            for lane,(file,pin) in TARGET.items():
                raw=read_artifact(artifacts,file,64*1024*1024);_check(sha256(raw).hexdigest()==pin)
                write_new(release/file,raw);rows[lane]={"name":file}
            copies=work/"copies";copies.mkdir(mode=0o700)
            config=copies/"test-config.json";write_new(config,CONFIG)
            reviewed={}
            for n,old,applied,tables in (("staff",18,[19],STAFF_TABLES),("reg",13,[14],REG_TABLES),("website",None,[],set())):
                result,_=_review_copy(copies,release,rows,config,n,STORES[n],old_schemas[n],originals[n],old,applied,tables,None)
                reviewed[n]=result
            owner=subprocess.run([sys.executable,"-E",str(release/rows["owner-service"]["name"]),"--foundation-candidate",str(release),
                   "--config",str(config),"doctor"],stdin=subprocess.DEVNULL,capture_output=True,timeout=45)
            _check(owner.returncode==0)
            output=json.loads(owner.stdout)
            _check(output.get("ready") is True and (output.get("service"),output.get("version"),output.get("foundation_version"))==
                   ("LFC-Thor-Master-Control-Panel","0.1.0-dev.36","0.1.0-dev.65"))
            write_new(copies/name,plan_raw)
            _check(_plan(copies,tag)==(name,plan_raw))
            from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
            badge_public=Ed25519PrivateKey.from_private_bytes(badge).public_key().public_bytes_raw()
            report={"schema_version":1,"profile":"test","status":"reviewed-copy-only",
                    "selected_manifest_sha256":expected_current,"credential_anchor_manifest_sha256":proof["target_manifest_sha256"],
                    "credential_anchor_evidence_sha256":anchor_evidence,"source_continuity_sha256":proof["selected_continuity"],
                    "target_artifacts":{lane:pin for lane,(_,pin) in TARGET.items()},"stores":reviewed,
                    "training_plan_sha256":_digest(plan_raw),"badge_public_key_sha256":_digest(badge_public),
                    "credential_derivation_anchor_preserved":True,"staged":False,"activation_authorized":False}
            def recheck():
                # Recheck exact selected source and original anchor metadata
                # while both existing locks are still held.
                for p,n,size in source_metadata:_check(private_read(p,n,size)==snapshots[p,n])
                _check(_plan(gen,tag)==(name,plan_raw))
                _check(all(_snapshot(gen,n,owner,old_schemas[n])==originals[n] for n,owner in STORES.items()))
                _check(verify_committed(root,cache,key,host,current,anchor_evidence,clock=clock)==proof)
                for file,pin in TARGET.values():_check(sha256(read_artifact(artifacts,file,64*1024*1024)).hexdigest()==pin)
                require_no_local_bootstrap(root)
            try:
                yield _Copy(copies,release,SecretValue(wrap),SecretValue(tag),SecretValue(badge),report,recheck)
            finally:
                recheck()


def preview(root,cache,key,host,artifacts,expected_current,anchor_evidence):
    """Read-only exact selected generation rehearsal, no persistent output."""
    with _reviewed_copies(root,cache,key,host,artifacts,expected_current,anchor_evidence) as reviewed:
        return reviewed.report
