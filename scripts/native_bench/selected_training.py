"""Explicit local selected TEST event intent and exact owning scope.

No normal reopen writes or substitutes a different event. The authenticated
intent is published before typed creation; a local explicit preparation can
resume only missing, exactly planned rows after an interruption.
"""
from datetime import datetime, timedelta, timezone
from hmac import compare_digest, digest
from pathlib import Path
from tempfile import mkstemp
import os

from .selected_credentials import SelectedCredentialStores

PLAN = "selected-training-v1.json"
KEY = b"LFC TEST selected training plan v1\n"
IDS = ("org", "convention", "venue", "event", "department", "shift", "pool", "tier")
ORG = "LFC Synthetic Persistent Training"
CONVENTION = "Synthetic Training Convention"
VENUE = "Synthetic Training Venue"
EVENT = "Synthetic Test Event - no real registration"
DEPARTMENT = "Synthetic Training Operations"
SHIFT = "Synthetic Volunteer Shift"
POOL = "Synthetic Free Training Capacity"
TIER = "Synthetic Free Training Pass"


def _require(condition):
    if not condition:
        raise ValueError("Exact selected TEST training scope required")


def _secret(stores):
    _require(type(stores) is SelectedCredentialStores)
    stores.require_lease()
    _require(stores.staff.parent == stores.reg.parent)
    from bench_update.operator_status import _root, _private
    import stat
    for root,name in ((stores.staff,"staff"),(stores.reg,"reg")):
        _root(root)
        _require(_private(root/(name+".sqlite3"),stat.S_ISREG).st_size>=100)
    return stores.fixture_tag_key.reveal_bytes()


def _tag(key, plan):
    from lfc_foundation.values import encode_canonical
    return digest(key, KEY+encode_canonical(plan), "sha256").hex()


def _load(stores, *, create=False, clock):
    from bench_update.persistent_runtime import private_read
    from lfc_foundation.ecosystem.engine import sync_dir
    from lfc_foundation.values import decode_canonical, encode_canonical, new_id, parse_id, parse_timestamp, format_timestamp
    key = _secret(stores)
    root = stores.staff.parent
    path = root/PLAN
    try:
        raw = private_read(root, PLAN, 8192)
    except FileNotFoundError:
        if not create:
            raise ValueError("Explicit local training scope preparation required") from None
        # A missing marker with prior selected training rows is damage, not a
        # fresh scope. Never silently create another event and orphan accounts.
        from bench_update.migration_preview import _connect
        with _connect(stores.staff/"staff.sqlite3") as db:
            _require(db.execute("SELECT count(*) FROM organizations WHERE name=?",(ORG,)).fetchone()==(0,))
        with _connect(stores.reg/"reg.sqlite3") as db:
            _require(db.execute("SELECT count(*) FROM event_refs WHERE label=?",(EVENT,)).fetchone()==(0,))
        # New random canonical UUIDv4 identities are fixed before DB writes.
        today = datetime.fromtimestamp(int(clock()), tz=timezone.utc).replace(hour=0, minute=0, second=0, microsecond=0)
        plan = {**{name:new_id() for name in IDS}, "schema_version":1, "profile":"test",
                "start":format_timestamp(today-timedelta(days=1)), "end":format_timestamp(today+timedelta(days=330)),
                "shift_start":format_timestamp(today+timedelta(days=1,hours=9)),
                "shift_end":format_timestamp(today+timedelta(days=1,hours=10))}
        raw = encode_canonical({"plan":plan, "tag":_tag(key, plan)})
        fd, name = mkstemp(prefix=".selected-training-", dir=root)
        tmp = Path(name)
        try:
            with os.fdopen(fd, "wb") as out:
                out.write(raw);out.flush();os.fsync(out.fileno())
            os.link(tmp, path)  # no replacement of another local intent
            sync_dir(root)
        finally:
            tmp.unlink()
            sync_dir(root)
    value = decode_canonical(raw)
    _require(type(value) is dict and set(value) == {"plan","tag"})
    plan, tag = value["plan"], value["tag"]
    _require(type(plan) is dict and set(plan) == set(IDS)|{"schema_version","profile","start","end","shift_start","shift_end"}
             and type(plan["schema_version"]) is int and plan["schema_version"] == 1 and plan["profile"] == "test"
             and type(tag) is str and compare_digest(tag, _tag(key,plan)))
    _require(len({parse_id(plan[name]) for name in IDS}) == len(IDS))
    start, end, shift_start, shift_end = (parse_timestamp(plan[name]) for name in ("start","end","shift_start","shift_end"))
    _require(start < shift_start < shift_end < end and start <= datetime.fromtimestamp(int(clock()),tz=timezone.utc) < end)
    return plan


def _exact(db, sql, args, expected, *, missing=False):
    row = db.execute(sql, args).fetchone()
    if row is None and missing:
        return False
    _require(row == expected)
    return True


def _staff(stores, plan, *, prepare, clock):
    from lfc_foundation.config import Config
    from lfc_foundation.data import LocalStore, StoreConfig
    from lfc_foundation.identity import SyntheticAuthority, TrustPolicy
    from lfc_foundation.values import new_id
    from staff_system.domain import EventScope, StaffRepository
    from staff_system.identity import StaffAuthority, seed_test_operator
    from staff_system.identity.directory import ADMIN_ACTIONS
    from staff_system.operations.shifts import Shifts
    org, convention, venue, event, department, shift = (plan[k] for k in IDS[:6])
    scope = EventScope(org,event)
    with LocalStore(StoreConfig(stores.staff,"LFC-Staff-System","test")) as store:
        repo=StaffRepository(store);db=store.connection
        for sql, params, expected, create in (
            ("SELECT name FROM organizations WHERE id=?", (org,), (ORG,), lambda:repo.create_organization(org, ORG)),
            ("SELECT org_id,name FROM conventions WHERE id=?", (convention,), (org,CONVENTION), lambda:repo.create_convention(org,convention,CONVENTION)),
            ("SELECT org_id,name FROM venues WHERE id=?", (venue,), (org,VENUE), lambda:repo.create_venue(org,venue,VENUE)),
        ):
            if not _exact(db,sql,params,expected,missing=prepare):
                create()
                _exact(db,sql,params,expected)
        common=(org,convention,venue,EVENT,plan["start"],plan["end"])
        event_query="SELECT org_id,convention_id,venue_id,name,starts_at,ends_at,state,revision FROM editions WHERE id=?"
        row=db.execute(event_query,(event,)).fetchone()
        if prepare and row is None:
            repo.create_edition(scope,convention,venue,EVENT,plan["start"],plan["end"])
            row=db.execute(event_query,(event,)).fetchone()
        if prepare and row==(*common,"draft",0):
            _require(repo.transition(scope,0,"published")=="updated")
        _exact(db,event_query,(event,),(*common,"published",1))
        query="SELECT org_id,edition_id,name FROM departments WHERE id=?"
        if not _exact(db,query,(department,),(org,event,DEPARTMENT),missing=prepare):
            _require(repo.create_department(scope,department,DEPARTMENT)=="created")
            _exact(db,query,(department,),(org,event,DEPARTMENT))
        query="SELECT org_id,edition_id,department_id,name,starts_at,ends_at,capacity FROM staff_shifts WHERE id=?"
        expected=(org,event,department,SHIFT,plan["shift_start"],plan["shift_end"],12)
        if not _exact(db,query,(shift,),expected,missing=prepare):
            # Never usable from LAN. This isolated setup subject expires quickly,
            # and can only create the one planned shift via the owning API.
            trust=TrustPolicy("https://selected-training-setup.synthetic.invalid","lfc-staff-api","staff",
                              staff_acr="urn:lfc:test:mfa",max_access_seconds=1800)
            authority=SyntheticAuthority(Config(profile="test"),trust,clock=clock)
            subject,actor=new_id(),new_id()
            seed_test_operator(store,trust,scope,subject,actor,int(clock())+120)
            proof=authority.issue(subject," ".join(ADMIN_ACTIONS)).access
            _require(Shifts(StaffAuthority(store,trust,authority,clock=clock)).create(
                proof,scope,shift,department,SHIFT,plan["shift_start"],plan["shift_end"],12)=="created")
            _exact(db,query,(shift,),expected)


def _reg(stores, plan, staff_client, *, prepare, clock):
    from lfc_foundation.config import Config
    from lfc_foundation.data import LocalStore, StoreConfig
    from lfc_foundation.identity import SyntheticAuthority, TrustPolicy
    from lfc_foundation.permissions import Grant
    from lfc_foundation.values import new_id, format_timestamp
    from reg_system.domain import EventScope, RegRepository
    from reg_system.catalog import CatalogAdmin, CatalogStaffDirectory
    scope=EventScope(plan["org"],plan["event"])
    with LocalStore(StoreConfig(stores.reg,"LFC-Reg-System","test")) as store:
        repo=RegRepository(store);db=store.connection
        if prepare and repo.event(scope) is None:
            now=format_timestamp(datetime.fromtimestamp(int(clock()),tz=timezone.utc))
            _require(repo.refresh_event(scope,staff_client,now)=="created")
        ref=repo.event(scope)
        _require(ref is not None and ref["state"]=="published" and ref["label"]==EVENT
                 and ref["starts_at"]==plan["start"] and ref["ends_at"]==plan["end"]
                 and ref["revision"]==1 and ref["contract_version"]=="1.0.0")
        # Free synthetic test capacity only. No external payment rail or
        # additional durable payment DB is required for this selected mode.
        pool, tier = plan["pool"], plan["tier"]
        rows=(
            ("SELECT org_id,event_id,name,capacity FROM ticket_pools WHERE id=?",(pool,), (scope.org_id,scope.event_id,POOL,30)),
            ("SELECT org_id,event_id,pool_id,name,price_minor,sale_starts,sale_ends,eligibility FROM ticket_tiers WHERE id=?",(tier,),
             (scope.org_id,scope.event_id,pool,TIER,0,plan["start"],plan["end"],"verified-attendee")),
            ("SELECT tax_bps,fee_minor FROM fee_policies WHERE org_id=? AND event_id=? AND version=1",(scope.org_id,scope.event_id),(0,0)),
        )
        exists=[_exact(db,*row,missing=prepare) for row in rows]
        if not all(exists):
            trust=TrustPolicy("https://selected-training-setup.synthetic.invalid","lfc-reg-api","staff",
                              staff_acr="urn:lfc:test:mfa",max_access_seconds=1800)
            authority=SyntheticAuthority(Config(profile="test"),trust,clock=clock)
            subject,actor=new_id(),new_id()
            admin=CatalogAdmin(store,trust,authority,CatalogStaffDirectory(trust.issuer,subject,actor),
                               (Grant(actor,"staff",scope.org_id,scope.event_id,"reg.catalog.manage","allow",int(clock())+120),),clock=clock)
            proof=authority.issue(subject,"reg.catalog.manage").access
            for present,create in zip(exists,(
                lambda:admin.pool(proof,scope,pool,POOL,30),
                lambda:admin.tier(proof,scope,tier,pool,TIER,0,plan["start"],plan["end"],"verified-attendee"),
                lambda:admin.fee_policy(proof,scope,1,0,0),
            )):
                if not present:_require(create()=="created")
        for row in rows:_exact(db,*row)
        # This selected lane has no payment rail. Do not let an extra paid
        # tier or newer fee policy silently change the free-only fixture.
        for table in ("ticket_pools","ticket_tiers","fee_policies"):
            _require(db.execute("SELECT count(*) FROM "+table+" WHERE org_id=? AND event_id=?",
                                (scope.org_id,scope.event_id)).fetchone()==(1,))


def prepare_staff_scope(stores, *, confirm_test, clock):
    """Explicit operator preparation; no implicit initialization on login."""
    _require(confirm_test is True)
    plan=_load(stores,create=True,clock=clock)
    _staff(stores,plan,prepare=True,clock=clock)
    from lfc_foundation.data import LocalStore,StoreConfig
    from staff_system.domain import EventScope
    from staff_system.identity.local_credentials import LocalStaffCredentials
    from .selected_staff_reviewers import prepare_reviewers
    with LocalStore(StoreConfig(stores.staff,"LFC-Staff-System","test")) as store:
        local=LocalStaffCredentials(store,stores.staff_wrap_key,clock=clock)
        prepare_reviewers(stores,plan,EventScope(plan["org"],plan["event"]),store,local,clock=clock)
    return plan


def prepare_reg_scope(stores, staff_client, *, confirm_test, clock):
    _require(confirm_test is True)
    plan=_load(stores,clock=clock)
    _staff(stores,plan,prepare=False,clock=clock)
    _reg(stores,plan,staff_client,prepare=True,clock=clock)
    return plan


def read_training_scope(stores, *, clock):
    plan=_load(stores,clock=clock)
    _staff(stores,plan,prepare=False,clock=clock)
    _reg(stores,plan,None,prepare=False,clock=clock)
    return plan
