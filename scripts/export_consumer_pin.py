"""Export a development-only consumer lock after verifying an independently signed candidate."""
from argparse import ArgumentParser
from hashlib import sha256
from io import BytesIO
import json
from pathlib import Path
from zipfile import ZipFile
from build import ROOT, VERSION
from lfc_foundation.release import verify_manifest
from lfc_foundation.release.artifacts import read_artifact
from consume_pin import CONSUMERS, parse_pin


def make_pin(root, public_key, commit, consumer):
    manifest = verify_manifest(root, read_artifact(root, "manifest.json", 256 * 1024),
                               read_artifact(root, "manifest.ed25519", 64), public_key,
                               expected_version=VERSION, expected_commit=commit)
    matrix_bytes = (ROOT / "registry/consumer-compatibility.json").read_bytes()
    matrix = json.loads(matrix_bytes)
    if (matrix["provider_version"] != VERSION or matrix["release_status"] != "development-candidate"
            or matrix["product_acceptance"] != "pending-owner"):
        raise ValueError("Invalid development matrix.")
    shared = read_artifact(root, manifest["artifacts"][1]["name"])
    if sha256(shared).hexdigest() != manifest["artifacts"][1]["sha256"]:
        raise ValueError("Shared bundle changed.")
    with ZipFile(BytesIO(shared)) as archive:
        if archive.read("registry/consumer-compatibility.json") != matrix_bytes:
            raise ValueError("Compatibility matrix not bound to candidate.")
    edge = next(item for item in matrix["edges"] if item["consumer"] == consumer)
    pin = {"schema_version": 1, "provider": "LFC-Foundation",
           "consumer": consumer, "status": "development-only", "version": VERSION,
           "source_commit": commit, "dependencies_sha256": manifest["dependencies_sha256"],
           "compatibility_sha256": manifest["compatibility_sha256"], "matrix_sha256": sha256(matrix_bytes).hexdigest(),
           "artifacts": manifest["artifacts"], "required_capabilities": edge["required_capabilities"]}
    raw = json.dumps(pin, sort_keys=True, indent=2).encode() + b"\n"
    parse_pin(raw, consumer)
    return raw


def main():
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("--candidate-dir", type=Path, required=True)
    parser.add_argument("--trusted-public-key", type=Path, required=True)
    parser.add_argument("--expected-commit", required=True)
    parser.add_argument("--consumer", choices=sorted(CONSUMERS), required=True)
    args = parser.parse_args()
    key = args.trusted_public_key.absolute()
    raw = make_pin(args.candidate_dir.absolute(), read_artifact(key.parent, key.name, 32),
                   args.expected_commit, args.consumer)
    print(raw.decode(), end="")


if __name__ == "__main__":
    main()
