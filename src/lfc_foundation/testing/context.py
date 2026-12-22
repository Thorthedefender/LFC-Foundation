"""Fixture scopes and explicitly synthetic principals."""
from dataclasses import dataclass
from pathlib import Path
import json

from ..config import Config
from ..identity import Principal
from ..permissions import Grant, ProviderPolicy
from ..values import parse_id

STAFF = "https://staff.synthetic.invalid"
ATTENDEE = "https://attendee.synthetic.invalid"
AUDIENCE = "lfc-reg-api"
CHECKIN = "reg.badge.checkin"
READ_SELF = "reg.order.read-self"


@dataclass(frozen=True)
class Fixture:
    clock: int
    ids: dict
    events: tuple

    @classmethod
    def load(cls, path: Path, config: Config):
        if config.profile != "test":
            raise ValueError("Reference fixtures require test profile.")
        data = json.loads(path.read_text(encoding="utf-8"))
        if data.get("schema_version") != 1 or data.get("profile") != "test":
            raise ValueError("Invalid fixture profile.")
        ids = data["ids"]
        for value in ids.values():
            parse_id(value)
        if len(set(ids.values())) != len(ids):
            raise ValueError("Duplicate fixture IDs.")
        return cls(data["clock"], ids, tuple(data["events"]))

    def principal(self, actor: str, realm: str, action: str) -> Principal:
        if realm not in ("staff", "attendee") or actor not in self.ids:
            raise ValueError("Invalid synthetic subject.")
        return Principal(self.ids[actor], STAFF if realm == "staff" else ATTENDEE,
                         "fixture-subject", AUDIENCE, realm, self.clock - 1,
                         self.clock + 100, (action,), realm == "staff")

    def staff_grant(self, actor: str, event: str) -> Grant:
        return Grant(actor_id=self.ids[actor], realm="staff", organization_id=self.ids["org"],
                     event_id=self.ids[event], action=CHECKIN, effect="allow", expires_at=self.clock + 100)

    def policy(self) -> ProviderPolicy:
        return ProviderPolicy("LFC-Reg-System", AUDIENCE, {"staff": STAFF, "attendee": ATTENDEE})
