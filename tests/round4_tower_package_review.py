"""Read-only compatibility inventory of the specific unsigned Round 4 cohort.

This compares packaged metadata as data, not runtime admission. Never imports
or executes the archives, alters existing pins, or contacts a host.
"""
import argparse
from contextlib import ExitStack
from hashlib import sha256
import io
import json
from pathlib import Path
from zipfile import ZipFile

PINS = {
    "foundation": (430826, "b3e72c21090a9852e17a48b9a8ca8f65694b5616e54a7134ebee353ef0babfe1"),
    "shared": (580371, "af000cbf2aa62a6a3c876aabf6d8627789a939cc8aab72aee8a9061b9972be63"),
    "staff": (449929, "49923d45257ab102d89b7ab21c4ce9057bbee61334e724280e3f026502808a69"),
    "registration": (340548, "aa715e3443a95c11d89df25fedf9283ea360c1995aaa6073dcd6e743bee23b15"),
    "website": (402958, "c46fb71e4140b238cca8d645e930e48f0e522c64451f3c23c7a1c10245429afa"),
    "master": (278390, "0e486434afd7ac719ccb95d6b1f5b396e5096caf504896b2a96525f417da9332"),
}
VERSIONS = {"staff": "0.1.0-dev.39", "registration": "0.1.0-dev.34",
            "website": "0.1.0-dev.40", "master": "0.1.0-dev.38"}
PREFIX = {"staff": "staff_system", "registration": "reg_system",
          "website": "website", "master": "lfc_owner"}
PROVIDER = {"staff": "LFC-Staff-System", "registration": "LFC-Reg-System"}
# Explicit relationships, not a search for any coincidentally matching bytes.
WEBSITE_CONTRACTS = (
    ("registration", "reg-local-credentials-v1.json", "identity/local-credentials-v1.json"),
    ("registration", "reg-local-recovery-v1.json", "identity/local-recovery-v1.json"),
    ("registration", "reg-portal-v1.json", "portal/portal-v1.json"),
    ("registration", "reg-registration-v1.json", "webapi/registration-v1.json"),
    ("staff", "staff-browser-local-credentials-v1.json", "identity/browser-local-credentials-v1.json"),
    ("staff", "staff-local-recovery-v1.json", "identity/local-recovery-v1.json"),
    ("staff", "staff-logistics-v1.json", "logistics/logistics-v1.json"),
    ("staff", "staff-public-program-v1.json", "program/public-program-v1.json"),
    ("staff", "staff-console-v1.json", "console/console-v1.json"),
)


def digest(raw):
    return sha256(raw).hexdigest()


def read_exact(path, pin):
    p = Path(path).absolute()
    if p.resolve(strict=True) != p or not p.is_file() or p.stat().st_size != pin[0]:
        raise ValueError("Package input not exact")
    raw = p.read_bytes()
    if len(raw) != pin[0] or digest(raw) != pin[1]:
        raise ValueError("Package input not exact")
    return raw


def compare(path_by_name):
    if set(path_by_name) != set(PINS):
        raise ValueError("Incomplete package inventory")
    rows, dependencies = [], []
    with ExitStack() as stack:
        z = {k: stack.enter_context(ZipFile(io.BytesIO(read_exact(path_by_name[k], p))))
             for k, p in PINS.items()}
        for archive in z.values():
            names = archive.namelist()
            if len(names) != len(set(names)) or archive.testzip() is not None:
                raise ValueError("Invalid exact archive")
        def bytes_at(key, path):
            return z[key].read(PREFIX[key] + "/" + path)
        def data(key, path):
            return json.loads(bytes_at(key, path))
        common = data("website", "integration/common-runtime-pin.json")
        master = data("master", "summary/provider-pins.json")
        staff_pin = data("registration", "integration/staff-provider-pin.json")
        for key, pin in (("website", common), ("master", master)):
            for source in PROVIDER:
                row = pin[PROVIDER[source]]
                dependencies.append({"consumer": key, "provider": source,
                                     "recorded_version": row["version"],
                                     "candidate_version": VERSIONS[source],
                                     "artifact_matches": row["artifact_sha256"] == PINS[source][1]})
        dependencies.append({"consumer": "registration", "provider": "staff",
                             "recorded_version": staff_pin["artifact_version"],
                             "candidate_version": VERSIONS["staff"],
                             "artifact_matches": staff_pin["artifact_sha256"] == PINS["staff"][1]})
        for provider, consumer_name, provider_path in WEBSITE_CONTRACTS:
            owner_digest = digest(bytes_at(provider, provider_path))
            consumer_digest = digest(bytes_at("website", "integration/" + consumer_name))
            row = {"contract": consumer_name, "provider": provider,
                   "packaged_copy_matches": owner_digest == consumer_digest}
            if provider == "registration":
                pin = common[PROVIDER[provider]]["contracts"][consumer_name]
            else:
                field = {"staff-browser-local-credentials-v1.json": "browser_contract_sha256",
                         "staff-local-recovery-v1.json": "recovery_contract_sha256",
                         "staff-console-v1.json": "contract_sha256"}.get(consumer_name)
                pin = (common[PROVIDER[provider]][field] if field else
                       data("website", "integration/staff-operations-pin.json")["contracts"][consumer_name])
            row["recorded_digest_matches_owner"] = pin == owner_digest
            rows.append(row)
        for consumer, consumer_path, provider, owner_path, pin in (
            ("website", "editorial/staff-website-grants-v1.json", "staff",
             "integration/website-grants-v1.json", data("website", "editorial/staff-provider-pin.json")["contract_sha256"]),
            ("registration", "integration/event-reference-v1.json", "staff",
             "integration/event-reference-v1.json", staff_pin["contract_sha256"]),
        ):
            owner_digest = digest(bytes_at(provider, owner_path))
            rows.append({"contract": consumer_path.rsplit("/", 1)[-1], "provider": provider,
                         "packaged_copy_matches": digest(bytes_at(consumer, consumer_path)) == owner_digest,
                         "recorded_digest_matches_owner": pin == owner_digest})
        summaries = []
        for provider, name in (("staff", "staff-summary-v1.json"), ("registration", "reg-summary-v1.json")):
            owner = data(provider, "summary/owner-summary-v1.json")
            prior = data("master", "summary/" + name)
            def version_enum(obj):
                return obj["components"]["schemas"]["OwnerSummary"]["properties"]["provider_version"]
            own_enum, old_enum = version_enum(owner)["enum"], version_enum(prior)["enum"]
            # Compare detached copies solely for reporting; no revised contract is emitted.
            version_enum(prior)["enum"] = own_enum
            summaries.append({"provider": provider, "recorded_version": old_enum,
                              "candidate_version": own_enum, "equal_except_provider_version": prior == owner})
        foundation_records = []
        for k in PREFIX:
            entries = data(k, "foundation-pin.json")["artifacts"]
            by_name = {r["name"]: (r["size"], r["sha256"]) for r in entries}
            foundation_records.append({"consumer": k, "core_matches": by_name.get("lfc-foundation-0.1.0-dev.65.pyz") == PINS["foundation"],
                                       "shared_matches": by_name.get("lfc-foundation-0.1.0-dev.65-shared.zip") == PINS["shared"]})
    return {"status": "review-only", "candidate_admitted": False,
            "contracts": rows, "provider_records": dependencies,
            "summary_version_comparisons": summaries, "foundation_records": foundation_records}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for name in PINS:
        parser.add_argument("--" + name, required=True, type=Path)
    args = parser.parse_args()
    print(json.dumps(compare(vars(args)), sort_keys=True, indent=2))
