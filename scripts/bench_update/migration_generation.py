"""Prepare a private, isolated TEST store generation; never select or activate it."""
from hashlib import sha256
from pathlib import Path
from tempfile import TemporaryDirectory
import json
import os
import subprocess
import sys

from lfc_foundation.ecosystem.bench import SERVICES
from lfc_foundation.ecosystem.engine import sync_dir, write_new
from lfc_foundation.ecosystem.manifest import ReleaseError
from lfc_foundation.values import encode_canonical
from .operator_status import _root
from .persistent_runtime import CONFIG, private_read
from .atomic_publish import publish_no_replace


def digest(raw):
    return sha256(raw).hexdigest()


def store_state(images, schemas):
    return {name: {"store_sha256": digest(image), "schema_sha256": schemas[name]}
            for name, image in sorted(images.items())}


def stage_generation(root, target, release, source_manifest, target_manifest,
                     binding_sha, source_backup_key_sha, originals, old_schemas, migrated_staff, staff_schema,
                     verify_snapshot, recheck):
    """Persist exactly the reviewed copy, retaining the old generation untouched.

    Caller holds both normal host locks and has independently verified the
    source, exact reviewed signed candidate and owning migration. No code here
    modifies the activation journal or starts or selects a runtime.
    """
    return stage_images(root,target,release,source_manifest,target_manifest,binding_sha,source_backup_key_sha,
                        originals,old_schemas,{**originals,"staff":migrated_staff},{**old_schemas,"staff":staff_schema},
                        verify_snapshot,recheck)


def stage_images(root,target,release,source_manifest,target_manifest,binding_sha,source_backup_key_sha,
                 originals,old_schemas,images,schemas,verify_snapshot,recheck,*,credential_transition=False):
    """Publish only exact reviewed synthetic copies; old evidence format stays immutable."""
    expected={store for _,_,store in SERVICES.values() if store}
    if not (set(originals)==set(old_schemas)==set(images)==set(schemas)==expected):
        raise ReleaseError("Exact owning generation store set required")
    if credential_transition:
        if (old_schemas["staff"]==schemas["staff"] or originals["staff"]==images["staff"]
                or old_schemas["website"]!=schemas["website"] or originals["website"]!=images["website"]
                or (old_schemas["reg"]==schemas["reg"])!=(originals["reg"]==images["reg"])):
            raise ReleaseError("Exact credential generation transition required")
    name = f"g-{target['sequence']:010d}-{target['release_id']}"
    parent = root / "generations"
    parent.mkdir(mode=0o700, exist_ok=True)
    parent = _root(parent)
    destination = parent / name
    if destination.exists() or destination.is_symlink():
        raise ReleaseError("Existing test generation never overwritten")
    # All copies in the destination filesystem; rename only after fsync.
    with TemporaryDirectory(prefix=".migration-", dir=parent) as tmp:
        generation = Path(tmp)
        for store, image in images.items():
            directory = generation / store
            directory.mkdir(mode=0o700)
            write_new(directory / (store + ".sqlite3"), image)
        config = generation / "test-config.json"
        write_new(config, CONFIG)
        # Each independent owning package must accept its copied store. No
        # owner service store is invented; all four packaged doctors run.
        rows = {row["id"]: row for row in target["artifacts"]}
        for lane, (owner, _, store) in SERVICES.items():
            row = rows[lane]
            dependencies = [d["id"] for d in row["dependencies"]
                            if d["id"] in ("foundation-core", "foundation-legacy-core")]
            if len(dependencies) != 1:
                raise ReleaseError("Exact generation dependency required")
            command = [sys.executable, "-E", str(release / row["name"]),
                       "--foundation-candidate", str(release), "--config", str(config)]
            if store:
                command += ["--store-root", str(generation / store)]
            result = subprocess.run([*command, "doctor"], stdin=subprocess.DEVNULL,
                                    capture_output=True, timeout=30)
            output = json.loads(result.stdout)
            if result.returncode or output.get("ready") is not True or (
                output.get("service"), output.get("version"), output.get("foundation_version")
            ) != (owner,row["version"],rows[dependencies[0]]["version"]):
                raise ReleaseError("Owning generation doctor denied")
            if store:
                actual = verify_snapshot(generation, store, owner, schemas[store])
                if actual != images[store]:
                    raise ReleaseError("Owning doctor altered staged data")
                sync_dir(generation / store)
        # The new generation has independent backup custody; prior encrypted
        # backups and their key stay with the prior generation.
        (generation / "backups").mkdir(mode=0o700)
        sync_dir(generation / "backups")
        backup_key=os.urandom(32)
        write_new(generation / "backup-key.bin", backup_key)
        marker = {"schema_version":1,"profile":"test","bootstrap_manifest_sha256":target_manifest,
                  "host_binding_sha256":binding_sha,"schemas":schemas}
        marker_bytes=encode_canonical(marker)
        write_new(generation / "runtime-marker.json", marker_bytes)
        evidence = {"schema_version":1,"profile":"test","generation_id":name,
                    "source_manifest_sha256":source_manifest,"target_manifest_sha256":target_manifest,
                    "host_binding_sha256":binding_sha,
                    "source_backup_key_sha256":source_backup_key_sha,
                    "target_backup_key_sha256":digest(backup_key),
                    "source_stores":store_state(originals,old_schemas),
                    "target_stores":store_state(images,schemas),
                    "activation_authorized":False}
        if credential_transition:
            evidence["schema_version"]=2
            evidence["transition"]="credential-schema-18-13"
        raw=encode_canonical(evidence)
        write_new(generation / "generation-evidence.json", raw)
        sync_dir(generation)
        # Check source state and signed candidate again immediately before
        # publishing the inert generation. No journal update.
        recheck()
        for owner,_,store in SERVICES.values():
            if store and verify_snapshot(generation,store,owner,schemas[store])!=images[store]:
                raise ReleaseError("Final staged data changed")
        if (private_read(generation,"runtime-marker.json",2048)!=marker_bytes or
            private_read(generation,"test-config.json",1024)!=CONFIG or
            private_read(generation,"generation-evidence.json",8192)!=raw or
            private_read(generation,"backup-key.bin",32)!=backup_key or
            any(_root(generation/"backups").iterdir())):
            raise ReleaseError("Final staged identity changed")
        publish_no_replace(generation,destination)
        sync_dir(root)
    return {"generation_id":name,"generation_evidence_sha256":digest(raw),
            "target_stores":evidence["target_stores"]}
