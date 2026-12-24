"""Local TEST dashboard read-only store identity presentation."""
from html import escape
import re

_HASH = re.compile(r"[a-f0-9]{64}")
_UNAVAILABLE = (
    "<section class='tile'><h2>Database store verification</h2>"
    "<p>Store evidence unavailable or test session busy. Refresh after the current operation.</p></section>"
)


_OWNERS={"staff":"LFC-Staff-System","reg":"LFC-Reg-System","website":"LFC-Website"}

def _inventory_panel(info):
    rows=info.get("stores")
    if (type(info.get("store_inventory_schema_version")) is not int
            or info["store_inventory_schema_version"]!=1
            or type(rows) is not dict or set(rows)!=set(_OWNERS)):
        return "<p>Per-store inventory unavailable; no database health claim.</p>"
    cards=[]
    for name,owner in _OWNERS.items():
        row=rows[name]
        if (type(row) is not dict or set(row)!={"owner","integrity","snapshot_bytes","applied_migrations","latest_migration"}
                or row["owner"]!=owner or row["integrity"]!="verified"
                or type(row["snapshot_bytes"]) is not int or not 100<=row["snapshot_bytes"]<=16*1024*1024
                or type(row["applied_migrations"]) is not int or type(row["latest_migration"]) is not int
                or not 0<=row["applied_migrations"]==row["latest_migration"]<=1000):
            return "<p>Per-store inventory unavailable; no database health claim.</p>"
        cards.append(f"<li><strong>{owner}</strong> · Integrity and schema verified<br>"
                     f"Latest migration {row['latest_migration']} · {row['applied_migrations']} applied<br>"
                     f"Verified snapshot size: {row['snapshot_bytes']:,} bytes</li>")
    return "<h3>Verified owning databases</h3><ul>"+"".join(cards)+"</ul>"


def store_status_panel(info):
    """Display only the exact current and generation identities from typed status.

    No paths, raw store records, keys, account data or operation authority enter
    this view. Invalid or mismatched status shape cannot claim verification.
    """
    if type(info) is not dict:
        return _UNAVAILABLE
    status = info.get("status")
    sequence = info.get("current_sequence")
    current = info.get("current_manifest_sha256")
    anchor = info.get("generation_anchor_manifest_sha256")
    migrated = info.get("selected_migrated_generation")
    recovery = info.get("selected_recovery_generation", False)
    pending = info.get("pending_recovery")
    if (status != "verified-committed-generation"
            or info.get("schema_version") != 1 or type(info.get("schema_version")) is not int
            or info.get("profile") != "test"
            or type(sequence) is not int or not 1 <= sequence <= 2147483647
            or type(current) is not str or not _HASH.fullmatch(current)
            or type(anchor) is not str or not _HASH.fullmatch(anchor)
            or any(type(x) is not bool for x in (migrated, recovery, pending))
            or (recovery and not migrated)
            or info.get("read_only") is not True
            or info.get("activation_authorized") is not False
            or info.get("live_health_checked") is not False):
        return _UNAVAILABLE

    if recovery:
        generation = "Reviewed recovery generation"
    elif migrated:
        generation = "Reviewed migrated generation"
    else:
        generation = "Original TEST database generation"

    if current == anchor:
        relation = "Current release is the database generation anchor."
    else:
        relation = "Current software release and database generation anchor differ. Existing verified database generation retained."

    notice = (
        "<p class='notice' role='status'>An update is pending. Only committed store evidence is shown.</p>"
        if pending else "<p>Committed store identity verified.</p>"
    )
    return (
        "<section class='tile'><h2>Database store verification</h2>"
        "<p class='muted'>verified-committed-generation</p>"
        f"<p><strong>Current release sequence {sequence}</strong><br>{generation}</p>"
        f"{notice}<p>{relation}</p>"
        "<details><summary>Exact reviewed manifest identities</summary>"
        "<dl><dt>Current software release SHA-256</dt>"
        f"<dd><code>{escape(current)}</code></dd>"
        "<dt>Database generation anchor SHA-256</dt>"
        f"<dd><code>{escape(anchor)}</code></dd></dl></details>"
        f"{_inventory_panel(info)}"
        "<p class='muted'>Read-only verified store identity; no live health, database change, or migration.</p>"
        "</section>"
    )
