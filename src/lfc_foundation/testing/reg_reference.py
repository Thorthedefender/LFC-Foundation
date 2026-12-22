"""Registration reference: free fixture capacity, own-order view and scoped check-in."""
from ..data import LocalStore
from ..permissions import Resource, RequestScope
from ..values import parse_id
from .context import Fixture, CHECKIN, READ_SELF


class RegReference:
    def __init__(self, store: LocalStore, fixture: Fixture, event_provider):
        if store.config.owner != "LFC-Reg-System" or store.config.profile != "test":
            raise ValueError("Reference requires isolated Reg test store.")
        self.store, self.fixture, self.events = store, fixture, event_provider
        self.policy = fixture.policy()
        with store.transaction() as db:
            db.execute("CREATE TABLE capacity(event TEXT PRIMARY KEY, remaining INTEGER CHECK(remaining>=0))")
            db.execute("CREATE TABLE registration(id TEXT PRIMARY KEY, event TEXT NOT NULL REFERENCES capacity(event), actor TEXT NOT NULL, badge TEXT UNIQUE NOT NULL, checked_in INTEGER NOT NULL DEFAULT 0)")
            db.executemany("INSERT INTO capacity VALUES(?,?)", ((e["id"], e["capacity"]) for e in fixture.events))

    def public_catalog(self, event: str):
        projection = self.events.public_event(event)
        if projection is None:
            return None
        row = self.store.connection.execute("SELECT remaining FROM capacity WHERE event=?", (event,)).fetchone()
        return {"event_id": event, "remaining": row[0], "price_minor": 0, "currency": "USD"} if row else None

    def register_free_fixture(self, event: str, actor: str, order: str, badge: str):
        # Explicit test-only fixture, not a production signup endpoint or authorization grant.
        for value in (event, actor, order, badge):
            parse_id(value)
        if actor not in (self.fixture.ids["attendee1"], self.fixture.ids["attendee2"]):
            return "denied"
        if self.events.public_event(event) is None:
            return "unavailable"
        with self.store.transaction() as db:
            old = db.execute("SELECT event,actor,badge FROM registration WHERE id=?", (order,)).fetchone()
            if old is not None:
                return "confirmed" if tuple(old) == (event, actor, badge) else "conflict"
            if db.execute("SELECT 1 FROM registration WHERE badge=?", (badge,)).fetchone():
                return "conflict"
            changed = db.execute("UPDATE capacity SET remaining=remaining-1 WHERE event=? AND remaining>0", (event,))
            if changed.rowcount != 1:
                return "sold-out"
            db.execute("INSERT INTO registration(id,event,actor,badge) VALUES(?,?,?,?)", (order, event, actor, badge))
            return "confirmed"

    def order(self, order: str, principal):
        row = self.store.connection.execute("SELECT event,actor,badge FROM registration WHERE id=?", (order,)).fetchone()
        if not row:
            return None
        org = self.fixture.ids["org"]
        resource = Resource("LFC-Reg-System", "order", org, row[0], order, owner_actor_id=row[1])
        if not self.policy.evaluate(READ_SELF, RequestScope(org, row[0]), resource, principal, now=self.fixture.clock).allowed:
            return None
        return {"order_id": order, "event_id": row[0], "badge_id": row[2], "payment": "not-required"}

    def checkin(self, event: str, badge: str, principal, grants: tuple):
        org = self.fixture.ids["org"]
        with self.store.transaction() as db:
            row = db.execute("SELECT event,checked_in FROM registration WHERE badge=?", (badge,)).fetchone()
            if row is None:
                return "denied"
            resource = Resource("LFC-Reg-System", "badge", org, row[0], badge)
            if not self.policy.evaluate(CHECKIN, RequestScope(org, event), resource, principal, grants, now=self.fixture.clock).allowed:
                return "denied"
            if row[1]:
                return "already-confirmed"
            db.execute("UPDATE registration SET checked_in=1 WHERE badge=?", (badge,))
            return "confirmed"
