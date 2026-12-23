"""Immutable per-release TEST credential generation links; journal remains selector."""
from hashlib import sha256
from pathlib import Path
import hmac
import re

from lfc_foundation.ecosystem.engine import protected_dir,sync_dir,write_new
from lfc_foundation.ecosystem.manifest import MAX_MANIFEST,ReleaseError
from lfc_foundation.release.artifacts import read_artifact
from lfc_foundation.values import decode_canonical,encode_canonical
from .connected_runtime import connected_arguments
from .operator_status import _root
from .reviewed_adapter import SELECTOR,verify_successor
from .credential_migration_preview import TARGET,_pins
from .persistent_runtime import private_read

_HASH=re.compile(r"[a-f0-9]{64}")
_NAME=re.compile(r"r-[0-9]{10}-[a-f0-9-]{36}")
_MAX_CHAIN=64
_GENERATION=re.compile(r"g-[0-9]{10}-[a-f0-9-]{36}")
_TAG_DOMAIN=b"LFC TEST credential generation link integrity v2\x00"


def _require(condition):
    if not condition:raise ReleaseError("Exact TEST credential generation link denied")


def _sha(value):
    return type(value) is str and _HASH.fullmatch(value) is not None


def _digest(path):
    return sha256(read_artifact(path,"manifest.json",MAX_MANIFEST)).hexdigest()


def _generation(manifest):
    return f"g-{manifest['sequence']:010d}-{manifest['release_id']}"


def _reviewed(path,manifest):
    digest,args=connected_arguments(path)
    _require(args[1]==SELECTOR)
    return digest


def _forward(current,target):
    # Every signed descendant is reviewed through the fixed connected adapter
    # and has monotonically advanced owning artifacts. Actual schema and
    # continuity are independently checked before the journal commits.
    _require(target["sequence"]>current["sequence"])
    verify_successor(current,target)
    return True


def _link_parent(root,*,create=False):
    parent=root/"credential-generation-links"
    if create:
        protected_dir(parent);parent=_root(parent);sync_dir(root)
        return parent
    if not parent.exists() and not parent.is_symlink():return None
    return _root(parent)


def _link_key(root,row,expected_evidence):
    """Derive a domain-separated local integrity key from reviewed custody.

    No signing key is present on the host. The independent generation
    evidence digest binds the random backup key before deriving a separate
    HMAC subkey; neither key nor raw store data is published.
    """
    identity=row.get("generation_id")
    _require(type(identity) is str and _GENERATION.fullmatch(identity))
    generation=_root(_root(root/"generations")/identity)
    raw=private_read(generation,"generation-evidence.json",8192)
    _require(sha256(raw).hexdigest()==expected_evidence)
    evidence=decode_canonical(raw)
    _require(type(evidence) is dict and evidence.get("profile")=="test"
             and evidence.get("schema_version")==2 and evidence.get("transition")=="credential-schema-18-13"
             and evidence.get("generation_id")==identity
             and evidence.get("target_manifest_sha256")==row.get("anchor_manifest_sha256"))
    key=private_read(generation,"backup-key.bin",32)
    _require(len(key)==32 and sha256(key).hexdigest()==evidence.get("target_backup_key_sha256"))
    return hmac.digest(key,_TAG_DOMAIN,"sha256")


def _seal(root,row,expected_evidence):
    key=_link_key(root,row,expected_evidence)
    return encode_canonical({"record":row,"tag":hmac.digest(key,encode_canonical(row),"sha256").hex()})


def _read(root,parent,name,expected_evidence):
    _require(type(name) is str and _NAME.fullmatch(name))
    if parent is None:return None
    file=parent/(name+".json")
    if not file.exists() and not file.is_symlink():return None
    raw=private_read(parent,file.name,8192)
    value=decode_canonical(raw)
    _require(type(value) is dict and set(value)=={"record","tag"}
             and type(value["record"]) is dict and _sha(value["tag"]))
    row=value["record"]
    key=_link_key(root,row,expected_evidence)
    _require(hmac.compare_digest(value["tag"],hmac.digest(key,encode_canonical(row),"sha256").hex()))
    return raw,row


def resolve_anchor(root,journal,release,expected_evidence,binding_sha):
    """Resolve an exact retained reviewed credential release through a bounded signed chain.

    Read-only and callable for a current or pending path, NOT authority to
    activate either. Caller separately verifies the journal and stage.
    """
    _require(_sha(expected_evidence) and _sha(binding_sha))
    release=Path(release).absolute()
    name=release.name
    path,manifest=journal._existing(name)
    _require(path==release)
    first_path,first_manifest=path,manifest
    expected_anchor=None
    parent=_link_parent(root)
    chain=[]
    for count in range(_MAX_CHAIN+1):
        manifest_sha=_reviewed(path,manifest)
        link=_read(root,parent,name,expected_evidence)
        if link is None:
            _pins(manifest,TARGET)
            anchor=(name,manifest_sha,_generation(manifest))
            _require(expected_anchor is None or expected_anchor==anchor)
            return {"anchor":path,"anchor_manifest":manifest,"generation_id":anchor[2],
                    "selected":first_path,"selected_manifest":first_manifest,"links":chain}
        _require(count<_MAX_CHAIN)
        raw,row=link
        expected={"schema_version":2,"profile":"test","target_release":name,
                  "target_manifest_sha256":manifest_sha,"host_binding_sha256":binding_sha,
                  "generation_evidence_sha256":expected_evidence}
        _require(set(row)==set(expected)|{"previous_release","previous_manifest_sha256",
                    "anchor_release","anchor_manifest_sha256","generation_id","source_continuity"}
                 and type(row["schema_version"]) is int and all(row[k]==v for k,v in expected.items())
                 and type(row["previous_release"]) is str and _NAME.fullmatch(row["previous_release"])
                 and type(row["anchor_release"]) is str and _NAME.fullmatch(row["anchor_release"])
                 and all(_sha(row[k]) for k in ("previous_manifest_sha256","anchor_manifest_sha256","source_continuity")))
        anchor=(row["anchor_release"],row["anchor_manifest_sha256"],row["generation_id"])
        _require(expected_anchor is None or expected_anchor==anchor)
        expected_anchor=anchor
        previous,old=journal._existing(row["previous_release"])
        _require(_reviewed(previous,old)==row["previous_manifest_sha256"] and _forward(old,manifest))
        chain.append((name,sha256(raw).hexdigest(),row["source_continuity"]))
        path,manifest,name=previous,old,row["previous_release"]
    raise ReleaseError("TEST generation continuation chain exceeds bound")


def publish_link(root,journal,current,target,proof,expected_evidence,binding_sha):
    """Persist a new immutable link only while exact candidate is pending.

    A crash here leaves an inert candidate record. The existing journal
    remains committed to previous until candidate health/continuity passes.
    """
    state=journal.state();pending=state["pending"]
    _require(not state["blocked"] and state["current"] is not None and pending is not None)
    old,old_manifest=journal._existing(state["current"])
    candidate,data=journal._existing(pending["candidate"])
    _require(old==current and candidate==target and pending["previous"]==state["current"]
             and state["highwater"]==data["sequence"] and _forward(old_manifest,data)
             and proof["selected_continuity"]==pending["continuity"])
    lineage=resolve_anchor(root,journal,old,expected_evidence,binding_sha)
    _require(lineage["anchor"]==proof["anchor_release"] and lineage["generation_id"]==proof["generation"].name
             and len(lineage["links"])<_MAX_CHAIN)
    anchor=lineage["anchor"];anchor_manifest=lineage["anchor_manifest"]
    row={"schema_version":2,"profile":"test","target_release":candidate.name,
         "target_manifest_sha256":_reviewed(candidate,data),"host_binding_sha256":binding_sha,
         "generation_evidence_sha256":expected_evidence,"previous_release":old.name,
         "previous_manifest_sha256":_reviewed(old,old_manifest),"anchor_release":anchor.name,
         "anchor_manifest_sha256":_reviewed(anchor,anchor_manifest),"generation_id":lineage["generation_id"],
         "source_continuity":pending["continuity"]}
    parent=_link_parent(root,create=True)
    raw=_seal(root,row,expected_evidence)
    write_new(parent/(candidate.name+".json"),raw)
    sync_dir(parent)
    _require(journal.state()==state and _read(root,parent,candidate.name,expected_evidence)==(raw,row))
    linked=resolve_anchor(root,journal,candidate,expected_evidence,binding_sha)
    _require(linked["anchor"]==anchor and linked["links"][0][2]==pending["continuity"])
    return linked
