#!/usr/bin/env python3
"""Persistent, offline TEST bench viewer for operator-exported status snapshots.

This program reads only an explicitly selected local JSON bundle. It has no
watcher lifecycle, network, trust or account operations. Displaying an imported
observation does not reverify it or establish current host health.
"""
from argparse import ArgumentParser
from datetime import datetime, timezone
from html import escape
import sys
from pathlib import Path
from time import time
import json
import re

MAX_BYTES = 65536
DISPLAY_FRESHNESS_SECONDS = 120
PAGES = ("Overview", "Updater", "Services", "Database", "Devices", "Logs", "Recovery")
HASH = re.compile(r"[0-9a-f]{64}")
RESULTS = {"activated", "rollback-verified", "available", "current", "busy", "unavailable"}
SERVICE_STATES = {"active", "inactive", "activating", "deactivating", "failed", "unknown"}
UNKNOWN = "Unavailable in imported sample"


def as_map(value):
    return value if type(value) is dict else {}


def uint(value):
    return value if type(value) is int and 0 <= value <= 2**63-1 else None


def label(value):
    return str(value) if value is not None else UNKNOWN


def yesno(value):
    return "yes" if value is True else "no" if value is False else UNKNOWN


def digest(value):
    return value if type(value) is str and HASH.fullmatch(value) else UNKNOWN


def age(sample, now):
    when = uint(sample.get("observed_at"))
    if when is None:
        return "Observation time not provided"
    difference = int(now) - when
    if difference < 0:
        return "Observation timestamp is ahead of this viewer clock"
    prefix = "Older imported observation" if difference > DISPLAY_FRESHNESS_SECONDS else "Imported observation"
    return f"{prefix}: {difference}s old"


def sample_time_comparison(update, generation, now):
    """Explain only the timing of two independent imported observations."""
    first=uint(update.get("observed_at"))
    second=uint(generation.get("observed_at"))
    if first is None or second is None:
        return ["Sample time comparison unavailable: observation time missing."]
    if first>int(now) or second>int(now):
        return ["Sample time comparison unavailable: an observation is ahead of this viewer clock."]
    difference=abs(first-second)
    lines=[f"Sample timestamps differ by {difference}s; not a simultaneous observation." if difference
           else "Sample timestamps coincide; still separate imported observations."]
    if int(now)-min(first,second)>DISPLAY_FRESHNESS_SECONDS:
        lines.append("At least one sample is older; refresh both before comparison.")
    return lines


def lane(bundle, key, profile="test"):
    sample = as_map(bundle.get(key))
    return sample if sample.get("profile") == profile and type(sample.get("schema_version")) is int and sample["schema_version"] == 1 else {}


# Fixed observation vocabulary from the selected synthetic TEST session's
# database report. Unknown values, paths, identifiers and row contents are
# not carried forward by the importer or displayed.
STORE_FIELDS = {
    "staff": ("LFC-Staff-System", ("active_invited_local_staff", "volunteer_requests", "committed_role_changes")),
    "reg": ("LFC-Reg-System", ("generation_local_attendee_accounts", "event_profiles", "confirmed_free_orders", "event_badges", "event_pending_orders")),
    "website": ("LFC-Website", ("event_editorial_pages", "event_published_pages")),
}
ROLE_FIELDS = ("volunteer", "registration-desk", "badge-operator")


def store_sample(report):
    """Minimize an explicitly selected, read-only synthetic store report."""
    if type(report) is not dict or report.get("profile") != "synthetic-test" or report.get("read_only") is not True:
        raise ValueError("Expected read-only synthetic TEST store observation")
    rows=report.get("stores")
    if type(rows) is not dict:
        raise ValueError("Expected store observations")
    out={"profile":"synthetic-test","read_only":True,"stores":{}}
    if "observed_at" in report:
        when=uint(report["observed_at"])
        if when is None:raise ValueError("Invalid store observation time")
        out["observed_at"]=when
    def counts(source, names):
        if type(source) is not dict:raise ValueError("Invalid store counts")
        selected={}
        for name in names:
            if name in source:
                n=uint(source[name])
                if n is None:raise ValueError("Invalid store count")
                selected[name]=n
        return selected
    for key,(owner,names) in STORE_FIELDS.items():
        if key not in rows:continue
        row=rows[key]
        if type(row) is not dict or row.get("owner")!=owner:
            raise ValueError("Unexpected store observation")
        selected={"owner":owner,**counts(row,("applied_migrations","database_bytes"))}
        if "schema_sha256" in row:
            value=digest(row["schema_sha256"])
            if value==UNKNOWN:raise ValueError("Invalid store schema observation")
            selected["schema_sha256"]=value
        figures=row.get("counts",{})
        selected["counts"]=counts(figures,names)
        if key=="staff" and "ordinary_role_counts" in figures:
            selected["counts"]["ordinary_role_counts"]=counts(figures["ordinary_role_counts"],ROLE_FIELDS)
        out["stores"][key]=selected
    return out


def stores_view(report, now):
    try:sample=store_sample(report)
    except ValueError:return ["Store count observation unavailable."]
    rows=sample["stores"]
    lines=["Separate imported synthetic store observation; not bound to the generation report.", age(sample,now)]
    for key,(owner,names) in STORE_FIELDS.items():
        lines.append(owner+":")
        if key not in rows:
            lines.append("  "+UNKNOWN)
            continue
        row=rows[key];figures=row["counts"]
        lines.extend([f"  Applied migrations (reported): {label(row.get('applied_migrations'))}",
                      f"  Database bytes (reported): {label(row.get('database_bytes'))}",
                      f"  Schema digest (reported): {digest(row.get('schema_sha256'))}"])
        for name in names:
            lines.append(f"  {name.replace('_',' ')}: {label(figures.get(name))}")
        if key=="staff":
            roles=figures.get("ordinary_role_counts",{})
            for role in ROLE_FIELDS:
                lines.append(f"  Role {role}: {label(roles.get(role))}")
    lines.append("Counts are observed only; no data continuity or live health verified.")
    return lines


# Current release component labels are observations, not an installation plan.
# The known set is the Round 3/4 twelve-component TEST release cohort.
COMPONENT_IDS = (
    "foundation-core", "foundation-shared", "foundation-legacy-core", "foundation-legacy-shared",
    "registration-service", "staff-service", "website-service", "owner-service",
    "attendee-staff-android", "staff-windows", "owner-windows", "owner-android",
)
VERSION_LABEL = re.compile(r"(?:0|[1-9][0-9]{0,5})\.(?:0|[1-9][0-9]{0,5})\.(?:0|[1-9][0-9]{0,5})(?:-[0-9A-Za-z]+(?:[.-][0-9A-Za-z]+)*)?(?:\+[0-9A-Za-z]+(?:[.-][0-9A-Za-z]+)*)?")


def component_versions(value):
    """Return only well-formed labels for the fixed cohort."""
    if type(value) is not dict:
        raise ValueError("Invalid component observation")
    out={}
    for key in COMPONENT_IDS:
        if key not in value:continue
        version=value[key]
        if type(version) is not str or len(version)>64 or not VERSION_LABEL.fullmatch(version):
            raise ValueError("Invalid component version observation")
        out[key]=version
    return out


def component_view(current):
    if "component_versions" not in current:
        return ["Component version observation unavailable."]
    try:rows=component_versions(current["component_versions"])
    except ValueError:return ["Component version observation unavailable."]
    return [f"Reported component versions: {len(rows)} of {len(COMPONENT_IDS)} known labels",
            *[f"  {key}: {label(rows.get(key))}" for key in COMPONENT_IDS],
            "Reported versions only; installation and live health are not verified."]


# Explicitly selected resource sample from the existing TEST host observation
# contract. This viewer does not query the host or authenticate its scope.
RESOURCE_MAX = 9007199254740991
RESOURCE_LIMITS = {
    "logical_cpus": (1,4096), "memory_total_kib": (1,RESOURCE_MAX),
    "memory_available_kib": (0,RESOURCE_MAX), "fixture_disk_total_bytes": (1,RESOURCE_MAX),
    "fixture_disk_free_bytes": (0,RESOURCE_MAX), "os_uptime_seconds": (0,RESOURCE_MAX),
    "load_1_milli": (0,1000000000), "load_5_milli": (0,1000000000),
    "load_15_milli": (0,1000000000),
}


def resource_sample(report):
    """Retain bounded resource figures and original sample time, never host IDs."""
    if type(report) is not dict or report.get("contract_version")!="1.0.0" or report.get("profile")!="test":
        raise ValueError("Expected TEST resource observation")
    when=report.get("sampled_at_epoch")
    if type(when) is not int or not 1<=when<=RESOURCE_MAX:
        raise ValueError("Invalid resource observation time")
    state=report.get("status")
    metrics=report.get("metrics")
    out={"contract_version":"1.0.0","profile":"test","sampled_at_epoch":when,"status":state,"metrics":None}
    if state=="unavailable" and "metrics" in report and metrics is None:
        return out
    if state!="ready" or type(metrics) is not dict or metrics.get("architecture") not in ("armv7l","aarch64","x86_64"):
        raise ValueError("Invalid resource observation")
    figures={"architecture":metrics["architecture"]}
    for key,(lower,upper) in RESOURCE_LIMITS.items():
        n=metrics.get(key)
        if type(n) is not int or not lower<=n<=upper:
            raise ValueError("Invalid resource figure")
        figures[key]=n
    if (figures["memory_available_kib"]>figures["memory_total_kib"] or
        figures["fixture_disk_free_bytes"]>figures["fixture_disk_total_bytes"]):
        raise ValueError("Inconsistent resource figures")
    out["metrics"]=figures
    return out


def resource_view(report, now):
    try:sample=resource_sample(report)
    except ValueError:return ["Resource observation unavailable."]
    lines=["Separate imported TEST resource sample; not bound to other reports.",
           age({"observed_at":sample["sampled_at_epoch"]},now)]
    if sample["status"]=="unavailable":
        return lines+["Resource observation unavailable; no cached measurement."]
    m=sample["metrics"]
    def percent(part,total):
        tenths=part*1000//total
        return f"{tenths//10}.{tenths%10}%"
    def load(key):
        value=m[key]
        return f"{value//1000}.{value%1000:03d}"
    mem,total=m["memory_available_kib"],m["memory_total_kib"]
    free,capacity=m["fixture_disk_free_bytes"],m["fixture_disk_total_bytes"]
    lines.extend([
        f"Architecture (reported): {m['architecture']}; logical CPUs: {m['logical_cpus']}",
        f"OS-visible memory available / total: {mem:,} / {total:,} KiB ({percent(mem,total)} available)",
        f"Fixture filesystem free / total: {free:,} / {capacity:,} bytes ({percent(free,capacity)} free)",
        f"OS uptime (reported): {m['os_uptime_seconds']:,} seconds",
        "Load averages (1/5/15 min, not CPU usage percent): "+" / ".join(load(k) for k in ("load_1_milli","load_5_milli","load_15_milli")),
        "Percentages rounded down to 0.1%; these are reported figures, not live health or dedicated allocation.",
    ])
    return lines


def presentation(bundle, now):
    """Project only known report fields; never display free-form report contents."""
    update = lane(bundle, "update")
    generation = lane(bundle, "generation")
    # Service receipts have no profile or observation timestamp in their v1 shape.
    service = as_map(bundle.get("service")) if bundle.get("profile") == "test" else {}
    if service.get("status") != "reviewed-user-service":
        service = {}
    journal = as_map(update.get("journal"))
    current = as_map(journal.get("current"))
    seq = uint(current.get("sequence"))
    high = uint(journal.get("highwater"))
    selected = uint(generation.get("current_sequence"))
    result = journal.get("journal_result")
    result = result if isinstance(result, str) and result in RESULTS else UNKNOWN
    process = service.get("process_state")
    process = process if isinstance(process, str) and process in SERVICE_STATES else UNKNOWN
    evidence = (generation.get("status") == "verified-committed-generation"
                and generation.get("read_only") is True
                and generation.get("activation_authorized") is False)
    if not evidence:
        generation = {}
        selected = None
    agreement = ("Imported sequence observations agree" if seq == selected else
                 "Imported sequence observations differ; review fresh samples") if seq is not None and selected is not None else "Sequence comparison unavailable"
    header = ["LFC TEST BENCH | OFFLINE SNAPSHOT VIEWER", "Imported reports only; no live verification or control."]
    views = {
        "Overview": [f"Software sequence: {label(seq)}", f"Highwater: {label(high)}",
                     f"Selected generation software sequence: {label(selected)}", agreement,
                     f"Watcher process (reported): {process}",
                     "Updater sample: "+age(update, now), "Generation sample: "+age(generation, now),
                     *sample_time_comparison(update,generation,now),
                      "Live health: not independently checked by this viewer.", *resource_view(bundle.get("resources"),now)],
        "Updater": [age(update, now), f"Current sequence: {label(seq)}", f"Highwater: {label(high)}",
                    f"Last reported result: {result}", f"Blocked (reported): {yesno(journal.get('blocked'))}",
                    "Pending operation: " + ("none reported" if journal and "pending" in journal and journal["pending"] is None else "not shown in this viewer"),
                    "Highwater is not a claim that a release committed.", *component_view(current)],
        "Services": [f"Watcher process (reported): {process}", f"Enabled: {yesno(service.get('enabled'))}",
                     f"Boot enabled: {yesno(service.get('boot_enabled'))}", age(service, now),
                     "Process state is not live service health."],
        "Database": [age(generation, now), f"Generation evidence: {'reported committed' if evidence else UNKNOWN}",
                     f"Software sequence: {label(selected)}",
                     f"Current manifest: {digest(generation.get('current_manifest_sha256'))}",
                     f"Generation anchor: {digest(generation.get('generation_anchor_manifest_sha256'))}",
                     f"Continuity digest: {digest(generation.get('selected_store_continuity_sha256'))}",
                     "No store reopened or inspected by this viewer.", *stores_view(bundle.get("stores"),now)],
        "Devices": ["No device observations in this snapshot format. Device enrollment is not available here."],
        "Logs": ["Only bounded result labels are shown; open the Updater page.",
                 "No raw logs, paths, account data or secrets are imported into the display."],
        "Recovery": [age(generation, now), f"Migrated generation (reported): {yesno(generation.get('selected_migrated_generation'))}",
                     f"Recovery generation (reported): {yesno(generation.get('selected_recovery_generation'))}",
                     f"Pending recovery (reported): {yesno(generation.get('pending_recovery'))}",
                     f"Original credential anchor: {digest(generation.get('credential_anchor_manifest_sha256'))}",
                     "Recovery and activation cannot be requested from this viewer."],
    }
    return {page: "\n".join(header + ["", page.upper(), *lines]) for page, lines in views.items()}


def unique_pairs(pairs):
    result={}
    for key,value in pairs:
        if key in result:
            raise ValueError("Duplicate JSON member")
        result[key]=value
    return result


def load_bundle(path):
    with path.open("rb") as stream:
        raw = stream.read(MAX_BYTES + 1)
    if len(raw) > MAX_BYTES:
        raise ValueError("Snapshot too large")
    value = json.loads(raw, object_pairs_hook=unique_pairs)
    required={"profile","update","generation","service"}
    if type(value) is not dict or not required<=set(value)<=required|{"stores","resources"} or value["profile"]!="test":
        raise ValueError("Select a TEST snapshot bundle")
    return value


def display(path, page, *, clock=time, output=print):
    try:
        output(presentation(load_bundle(path), clock())[page])
        return True
    except (OSError, ValueError, UnicodeError, RecursionError):
        output("LFC TEST BENCH | Snapshot unavailable. No live status inferred. Refresh after selecting a valid export.")
        return False


def run(path, *, reader=input, output=print, clock=time):
    page = "Overview"
    while True:
        display(path, page, clock=clock, output=output)
        output("\n" + " | ".join(f"{i+1} {name}" for i,name in enumerate(PAGES)) + " | R Refresh | Q Quit")
        try:
            choice = reader("View: ").strip().lower()
        except (EOFError, KeyboardInterrupt):
            return
        if choice == "q":
            return
        if choice == "r":
            continue
        if choice in tuple(str(i+1) for i in range(len(PAGES))):
            page = PAGES[int(choice)-1]
        else:
            output("Choose a numbered read-only page, R or Q.")


def html_report(bundle, now):
    """Render one frozen, printable observation; no browser service or scripts."""
    rendered = datetime.fromtimestamp(int(now), timezone.utc).isoformat()
    views = presentation(bundle, now)
    links = "".join(f'<li><a href="#{page.lower()}">{page}</a></li>' for page in PAGES)
    sections = []
    for page in PAGES:
        # Omit the repeated terminal header; retain every projected observation.
        lines = views[page].splitlines()[4:]
        details = "".join(f"<li>{escape(line)}</li>" for line in lines)
        sections.append(f'<section id="{page.lower()}"><h2>{page}</h2><ul>{details}</ul></section>')
    return ('<!doctype html><html lang="en"><head><meta charset="utf-8">'
            '<meta name="viewport" content="width=device-width, initial-scale=1">'
            "<title>LFC TEST bench offline report</title>"
            "<style>body{font:16px/1.5 system-ui,sans-serif;max-width:80ch;margin:2rem auto;padding:0 1rem}"
            "nav ul{display:flex;gap:1rem;flex-wrap:wrap;list-style:none;padding:0}"
            "section{border-top:1px solid #bbb;margin-top:1.5rem;overflow-wrap:anywhere}"
            "li{margin:.25rem 0} @media print{nav{display:none}h2{break-after:avoid}li{break-inside:avoid}}</style>"
            "</head><body><header><h1>Static offline TEST report</h1>"
            f"<p>Rendered at {escape(rendered)}</p>"
            "<p>Observation ages are frozen at render time. Imported reports only; no live verification or control."
            " This is not a signed release, generation approval or current host health report.</p></header>"
            f'<nav aria-label="Report sections"><ul>{links}</ul></nav><main>'
            + "".join(sections) + "</main></body></html>")


def main():
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("snapshot", type=Path, help="Explicitly chosen local TEST JSON bundle")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--once", choices=PAGES, help="Print one page without the persistent menu")
    mode.add_argument("--report-html", action="store_true", help="Write one static printable report to stdout")
    args = parser.parse_args()
    if args.report_html:
        try:
            report = html_report(load_bundle(args.snapshot), time())
        except (OSError, ValueError, UnicodeError, RecursionError):
            print("Snapshot unavailable; no offline report produced.", file=sys.stderr)
            return 2
        print(report)
    elif args.once:
        return 0 if display(args.snapshot, args.once) else 2
    else:
        run(args.snapshot)


if __name__ == "__main__":
    raise SystemExit(main())
