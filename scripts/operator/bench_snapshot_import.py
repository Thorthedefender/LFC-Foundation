#!/usr/bin/env python3
"""Compose an offline viewer bundle from explicitly selected TEST JSON reports.

No host queries or report verification are performed. Unknown fields are
discarded; only the viewer's bounded vocabulary is carried forward. The
program emits JSON to stdout and never modifies input files.
"""
from argparse import ArgumentParser
from pathlib import Path
import json
import sys

from bench_snapshot_view import MAX_BYTES, HASH, RESULTS, SERVICE_STATES, uint, store_sample, component_versions, resource_sample


def mapping(value):
    if type(value) is not dict:
        raise ValueError("Invalid report object")
    return value


def fields(source, rules):
    output={}
    for key,check in rules.items():
        if key not in source:
            continue
        value=source[key]
        if not check(value):
            raise ValueError("Invalid observation field")
        output[key]=value
    return output


def boolean(value):
    return type(value) is bool


def number(value):
    return uint(value) is not None


def sha(value):
    return type(value) is str and HASH.fullmatch(value) is not None


def choice(*allowed):
    return lambda value: type(value) is str and value in allowed


def header(report):
    report=mapping(report)
    if report.get("profile")!="test" or type(report.get("schema_version")) is not int or report["schema_version"]!=1:
        raise ValueError("Explicit TEST v1 observation required")
    return {"profile":"test","schema_version":1,**fields(report,{"observed_at":number})}


def updater(report):
    out=header(report)
    if "journal" not in report or report["journal"] is None:
        return out
    journal=mapping(report["journal"])
    safe=fields(journal,{"highwater":number,"blocked":boolean,
                         "journal_result":choice(*RESULTS)})
    if "current" in journal and journal["current"] is not None:
        current=mapping(journal["current"])
        safe["current"]=fields(current,{"sequence":number})
        if "components" in current:
            safe["current"]["component_versions"]=component_versions(current["components"])
    if "pending" in journal:
        safe["pending"]=None if journal["pending"] is None else {"reported":True}
    out["journal"]=safe
    return out


def generation(report):
    out=header(report)
    out.update(fields(report,{"status":choice("verified-committed-generation","available","busy","unavailable"),
        "current_sequence":number,"current_manifest_sha256":sha,
        "generation_anchor_manifest_sha256":sha,"credential_anchor_manifest_sha256":sha,
        "selected_store_continuity_sha256":sha,"pending_recovery":boolean,
        "selected_migrated_generation":boolean,"selected_recovery_generation":boolean,
        "read_only":boolean,"activation_authorized":boolean}))
    return out


def service(report):
    report=mapping(report)
    # The existing service-status v1 shape has no profile or timestamp.
    # This is an explicitly selected observation, not a host binding.
    if report.get("status")!="reviewed-user-service" or ("profile" in report and report["profile"]!="test"):
        raise ValueError("Expected reviewed user service observation")
    return {"status":"reviewed-user-service",**fields(report,{
        "process_state":choice(*SERVICE_STATES),"enabled":boolean,
        "boot_enabled":boolean,"observed_at":number})}


def import_bundle(update=None, generation_report=None, service_report=None, store_report=None, resource_report=None):
    if all(report is None for report in (update,generation_report,service_report,store_report,resource_report)):
        raise ValueError("Select at least one report")
    out={"profile":"test",
            "update":updater(update) if update is not None else {},
            "generation":generation(generation_report) if generation_report is not None else {},
            "service":service(service_report) if service_report is not None else {}}
    if store_report is not None:out["stores"]=store_sample(store_report)
    if resource_report is not None:out["resources"]=resource_sample(resource_report)
    return out


def unique_pairs(pairs):
    result={}
    for key,value in pairs:
        if key in result:
            raise ValueError("Duplicate JSON member")
        result[key]=value
    return result


def read_report(path):
    if path is None:
        return None
    if not path.is_file():
        raise ValueError("Select a regular report file")
    with path.open("rb") as stream:
        raw=stream.read(MAX_BYTES+1)
    if len(raw)>MAX_BYTES:
        raise ValueError("Report too large")
    return mapping(json.loads(raw,object_pairs_hook=unique_pairs))


def main():
    parser=ArgumentParser(description=__doc__)
    parser.add_argument("--update",type=Path,help="Selected local updater report")
    parser.add_argument("--generation",type=Path,help="Selected local generation report")
    parser.add_argument("--service",type=Path,help="Selected local service report")
    parser.add_argument("--stores",type=Path,help="Selected local synthetic TEST store count report")
    parser.add_argument("--resources",type=Path,help="Selected local TEST host resource observation")
    args=parser.parse_args()
    try:
        result=import_bundle(read_report(args.update),read_report(args.generation),read_report(args.service),read_report(args.stores),read_report(args.resources))
        print(json.dumps(result,indent=2,sort_keys=True))
    except (OSError,ValueError,UnicodeError,RecursionError):
        print("Snapshot import unavailable. Select valid local TEST report JSON.",file=sys.stderr)
        return 2
    return 0


if __name__=="__main__":
    raise SystemExit(main())
