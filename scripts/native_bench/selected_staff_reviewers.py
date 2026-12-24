"""Generation-bound local synthetic reviewers; no externally usable credentials.

Exactly two fixture reviewers are prepared once, under explicit selected TEST
preparation. Their owning grants end with the training event; every local
operation uses fresh in-memory short proofs restricted to membership actions.
No new reviewer pair per enrollment/role change; never revive a missing plan.
"""
from hmac import compare_digest,digest
from pathlib import Path
from tempfile import mkstemp
import os

NAME="selected-staff-reviewers-v1.json"
DOMAIN=b"LFC TEST selected Staff reviewer intent v1\n"
ACTIONS=("staff.membership.read","staff.membership.grant","staff.membership.revoke")


def _require(condition):
    if not condition:raise ValueError("Exact selected TEST reviewer plan required")


def _mac(key,value):
    from lfc_foundation.values import encode_canonical
    return digest(key,DOMAIN+encode_canonical(value),"sha256").hex()


def _plan(stores,plan,trust,store,*,prepare,clock):
    from .selected_training import _secret
    from bench_update.persistent_runtime import private_read
    from lfc_foundation.values import decode_canonical,encode_canonical,new_id,parse_id,parse_timestamp
    from lfc_foundation.ecosystem.engine import sync_dir

    key=_secret(stores);root=stores.staff.parent
    expiry=int(parse_timestamp(plan["end"]).timestamp())
    _require(expiry>int(clock())+120)
    try:raw=private_read(root,NAME,8192)
    except FileNotFoundError:
        if not prepare:raise ValueError("Explicit selected training reviewer preparation required") from None
        # If older selected-local fixture reviewers are present, do not guess
        # or create more after a missing intent. A separate reviewed repair is
        # required. Other fixture setup issuers are not this local realm.
        existing=store.connection.execute(
            "SELECT count(*) FROM staff_memberships m JOIN staff_identities i ON i.actor_id=m.actor_id "
            "WHERE m.org_id=? AND m.edition_id=? AND m.role='fixture-admin' AND i.issuer=?",
            (plan["org"],plan["event"],trust.issuer)).fetchone()
        _require(existing==(0,))
        value={"schema_version":1,"profile":"test","org":plan["org"],"event":plan["event"],
               "issuer":trust.issuer,"expires":expiry,
               "reviewers":[{"subject":new_id(),"actor":new_id()} for _ in range(2)]}
        raw=encode_canonical({"reviewer_plan":value,"tag":_mac(key,value)})
        fd,name=mkstemp(prefix=".selected-reviewers-",dir=root);tmp=Path(name)
        try:
            with os.fdopen(fd,"wb") as out:out.write(raw);out.flush();os.fsync(out.fileno())
            os.link(tmp,root/NAME);sync_dir(root)
        finally:
            tmp.unlink();sync_dir(root)
    outer=decode_canonical(raw)
    _require(type(outer) is dict and set(outer)=={"reviewer_plan","tag"})
    value,tag=outer["reviewer_plan"],outer["tag"]
    _require(type(value) is dict and set(value)=={"schema_version","profile","org","event","issuer","expires","reviewers"}
             and type(tag) is str and compare_digest(tag,_mac(key,value))
             and type(value["schema_version"]) is int and value["schema_version"]==1
             and value["profile"]=="test" and (value["org"],value["event"],value["issuer"],value["expires"])==
                 (plan["org"],plan["event"],trust.issuer,expiry)
             and type(value["expires"]) is int and type(value["reviewers"]) is list and len(value["reviewers"])==2)
    _require(all(type(row) is dict and set(row)=={"subject","actor"} for row in value["reviewers"]))
    _require(len({parse_id(row[k]) for row in value["reviewers"] for k in ("subject","actor")})==4)
    return value


def _reviewers(stores,plan,scope,store,local,*,prepare,clock):
    from staff_system.identity import seed_test_operator,StaffAuthority
    from staff_system.identity.directory import ADMIN_ACTIONS
    from lfc_foundation.config import Config
    from lfc_foundation.identity import SyntheticAuthority

    stores.require_lease()
    _require((scope.org_id,scope.edition_id)==(plan["org"],plan["event"]))
    trust=local.trust("windows-staff")
    value=_plan(stores,plan,trust,store,prepare=prepare,clock=clock)
    rows=store.connection
    for reviewer in value["reviewers"]:
        actor,subject=reviewer["actor"],reviewer["subject"]
        identity=rows.execute("SELECT issuer,subject,active FROM staff_identities WHERE actor_id=?",(actor,)).fetchone()
        if identity is None and prepare:
            # Staff-owned typed fixture bootstrap, never a real account or
            # network grant. No reviewer password/MFA or local credential row.
            seed_test_operator(store,trust,scope,subject,actor,value["expires"])
            identity=rows.execute("SELECT issuer,subject,active FROM staff_identities WHERE actor_id=?",(actor,)).fetchone()
        _require(identity==(trust.issuer,subject,1))
        members=rows.execute("SELECT id,role,state FROM staff_memberships WHERE actor_id=? AND org_id=? AND edition_id=?",
                             (actor,scope.org_id,scope.edition_id)).fetchall()
        _require(len(members)==1 and members[0][1:]==("fixture-admin","active"))
        expected=sorted((action,"allow",value["expires"],0) for action in ADMIN_ACTIONS)
        _require(rows.execute("SELECT action,effect,expires_at,revoked FROM staff_grants WHERE membership_id=? ORDER BY action,effect",
                             (members[0][0],)).fetchall()==expected)
        _require(rows.execute("SELECT count(*) FROM staff_local_credentials WHERE actor_id=?",(actor,)).fetchone()==(0,))
    if prepare:return None
    synthetic=SyntheticAuthority(Config(profile="test"),trust,clock=clock)
    auth=StaffAuthority(store,trust,synthetic,clock=clock)
    tokens=tuple(synthetic.issue(row["subject"]," ".join(ACTIONS)).access for row in value["reviewers"])
    _require(len(set(tokens))==2)
    return auth,*tokens


def prepare_reviewers(stores,plan,scope,store,local,*,clock):
    """Explicit local selected fixture preparation. No direct SQL writes."""
    _reviewers(stores,plan,scope,store,local,prepare=True,clock=clock)


def reviewers(stores,scope,store,local,*,clock):
    from .selected_training import _load
    plan=_load(stores,clock=clock)
    return _reviewers(stores,plan,scope,store,local,prepare=False,clock=clock)
