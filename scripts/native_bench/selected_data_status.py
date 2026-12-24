"""Fixed read-only aggregate access to the three selected synthetic stores.

No user-provided SQL, arbitrary path, identity row, credential/seed, raw
record download, mutation, restore, or claim of live service readiness.
"""
from time import time
import stat
import sqlite3

OWNERS={"staff":"LFC-Staff-System","reg":"LFC-Reg-System","website":"LFC-Website"}
ROLES=("volunteer","registration-desk","badge-operator")


def _require(condition):
    if not condition:raise ValueError("Exact selected TEST store status required")


def _count(db,sql,parameters=()):
    row=db.execute(sql,parameters).fetchone()
    _require(type(row) is tuple and len(row)==1 and type(row[0]) is int and 0<=row[0]<=100000)
    return row[0]


def _staff(db,scope):
    org,event=scope
    rows=db.execute("SELECT m.role,count(*) FROM staff_local_credentials c JOIN staff_memberships m "
        "ON m.id=c.invite_id AND m.actor_id=c.actor_id "
        "WHERE m.org_id=? AND m.edition_id=? AND m.state='active' GROUP BY m.role ORDER BY m.role",(org,event)).fetchall()
    _require(all(role in ROLES and type(number) is int and 0<=number<=100000 for role,number in rows))
    roles={name:0 for name in ROLES};roles.update(dict(rows))
    return {"active_invited_local_staff":sum(roles.values()),"ordinary_role_counts":roles,
            "volunteer_requests":_count(db,"SELECT count(*) FROM staff_volunteer_requests WHERE org_id=? AND edition_id=?",scope),
            "committed_role_changes":_count(db,"SELECT count(*) FROM staff_role_change_events WHERE org_id=? AND edition_id=?",scope)}


def _reg(db,scope):
    return {"generation_local_attendee_accounts":_count(db,"SELECT count(*) FROM attendee_local_credentials"),
            "event_profiles":_count(db,"SELECT count(*) FROM attendees WHERE org_id=? AND event_id=?",scope),
            "confirmed_free_orders":_count(db,"SELECT count(*) FROM reg_orders WHERE org_id=? AND event_id=? AND state='confirmed' AND total_minor=0",scope),
            "event_badges":_count(db,"SELECT count(*) FROM badges WHERE org_id=? AND event_id=?",scope),
            "event_pending_orders":_count(db,"SELECT count(*) FROM reg_orders WHERE org_id=? AND event_id=? AND state='pending'",scope)}


def _website(db,scope):
    return {"event_editorial_pages":_count(db,"SELECT count(*) FROM editorial_pages WHERE org_id=? AND event_id=?",scope),
            "event_published_pages":_count(db,"SELECT count(*) FROM editorial_pages WHERE org_id=? AND event_id=? AND published_revision IS NOT NULL",scope)}


def inspect(stores,*,clock=time):
    try:return _inspect(stores,clock=clock)
    except sqlite3.Error:raise ValueError("Selected TEST database verification unavailable") from None


def _inspect(stores,*,clock):
    from .selected_credentials import SelectedCredentialStores
    from .selected_training import _load
    from bench_update.operator_status import _root,_private
    from bench_update.migration_preview import _connect,LIMIT
    from lfc_foundation.recovery.health import verify_connection
    from lfc_foundation.ecosystem.manifest import SHA

    _require(type(stores) is SelectedCredentialStores)
    stores.require_lease()
    plan=_load(stores,clock=clock);scope=(plan["org"],plan["event"])
    root=_root(stores.staff.parent)
    schemas=dict(stores.schema_pins)
    _require(set(schemas)==set(OWNERS) and all(type(x) is str and SHA.fullmatch(x) for x in schemas.values()))
    result={}
    for name,project in (("staff",_staff),("reg",_reg),("website",_website)):
        directory=_root(root/name);path=directory/(name+".sqlite3")
        size=_private(path,stat.S_ISREG).st_size
        _require(100<=size<=LIMIT)
        with _connect(path) as db:
            verify_connection(db,OWNERS[name],schemas[name])
            result[name]={"owner":OWNERS[name],"schema_sha256":schemas[name],
                "applied_migrations":_count(db,"SELECT count(*) FROM lfc_schema_migrations"),
                "database_bytes":size,"counts":project(db,scope)}
    return {"profile":"synthetic-test","read_only":True,"generation_id":root.name,
            "scope":{"org":scope[0],"event":scope[1]},"stores":result,"live_service_health_checked":False}
