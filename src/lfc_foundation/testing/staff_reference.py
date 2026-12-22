"""Staff-owned synthetic event read interface, with public field allowlist."""
from ..data import LocalStore
from .context import Fixture


class StaffReference:
    def __init__(self, store: LocalStore, fixture: Fixture):
        if store.config.owner != "LFC-Staff-System" or store.config.profile != "test":
            raise ValueError("Reference requires isolated Staff test store.")
        self.store = store
        with store.transaction() as db:
            db.execute("CREATE TABLE event(id TEXT PRIMARY KEY, label TEXT NOT NULL, published INTEGER NOT NULL, private_note TEXT NOT NULL)")
            db.executemany("INSERT INTO event VALUES(?,?,?,?)",
                ((e["id"], e["label"], int(e["published"]), "SYNTHETIC-PRIVATE") for e in fixture.events))

    def public_event(self, event_id: str):
        row = self.store.connection.execute("SELECT id,label FROM event WHERE id=? AND published=1", (event_id,)).fetchone()
        return {"id": row[0], "label": row[1]} if row else None
