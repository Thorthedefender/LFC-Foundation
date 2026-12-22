from pathlib import Path
import tempfile
import unittest

from lfc_foundation.config import Config
from lfc_foundation.data import LocalStore, StoreConfig
from lfc_foundation.testing.context import Fixture, CHECKIN, READ_SELF
from lfc_foundation.testing.staff_reference import StaffReference
from lfc_foundation.testing.reg_reference import RegReference
from lfc_foundation.testing.website_reference import WebsiteReference

FIXTURE = Path(__file__).resolve().parents[1] / "fixtures/ecosystem-v1.json"


class ReferenceEcosystemTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        root = Path(self.temp.name)
        self.fixture = Fixture.load(FIXTURE, Config(profile="test"))
        self.ids = self.fixture.ids
        staff = LocalStore(StoreConfig(root, "LFC-Staff-System", "test"))
        reg = LocalStore(StoreConfig(root, "LFC-Reg-System", "test"))
        self.addCleanup(staff.close)
        self.addCleanup(reg.close)
        self.staff = StaffReference(staff, self.fixture)
        self.reg = RegReference(reg, self.fixture, self.staff)
        self.web = WebsiteReference(self.staff, self.reg)

    def reserve(self, actor="attendee1", order="order1", badge="badge1", event="e1"):
        return self.reg.register_free_fixture(*(self.ids[x] for x in (event, actor, order, badge)))

    def test_public_projection_includes_only_published(self):
        page = self.web.public_page(self.ids["e1"])
        self.assertEqual(page["catalog"]["remaining"], 1)
        self.assertNotIn("SYNTHETIC-PRIVATE", str(page))
        self.assertIsNone(self.web.public_page(self.ids["e2"]))
        self.assertEqual(self.reserve(event="e2"), "unavailable")

    def test_free_registration_capacity_and_idempotent_replay(self):
        self.assertEqual(self.reserve(), "confirmed")
        self.assertEqual(self.reserve(), "confirmed")
        self.assertEqual(self.reserve(actor="attendee2"), "conflict")
        self.assertEqual(self.reserve(actor="attendee2", order="order2", badge="badge2"), "sold-out")
        self.assertEqual(self.web.public_page(self.ids["e1"])["catalog"]["remaining"], 0)
        self.assertEqual(self.reg.store.connection.execute("SELECT count(*) FROM registration").fetchone()[0], 1)

    def test_attendee_and_scoped_staff_flow(self):
        self.assertEqual(self.reserve(), "confirmed")
        attendee = self.fixture.principal("attendee1", "attendee", READ_SELF)
        alien = self.fixture.principal("attendee2", "attendee", READ_SELF)
        self.assertEqual(self.web.attendee_order(self.ids["order1"], attendee)["payment"], "not-required")
        self.assertIsNone(self.web.attendee_order(self.ids["order1"], alien))
        staff1 = self.fixture.principal("staff1", "staff", CHECKIN)
        staff2 = self.fixture.principal("staff2", "staff", CHECKIN)
        grant1 = self.fixture.staff_grant("staff1", "e1")
        grant2 = self.fixture.staff_grant("staff2", "e2")
        badge = self.ids["badge1"]
        self.assertEqual(self.web.staff_checkin(self.ids["e1"], badge, staff2, (grant2,)), "denied")
        self.assertEqual(self.web.staff_checkin(self.ids["e2"], badge, staff1, (grant1,)), "denied")
        self.assertEqual(self.web.staff_checkin(self.ids["e1"], badge, attendee, (grant1,)), "denied")
        self.assertEqual(self.reg.store.connection.execute("SELECT checked_in FROM registration").fetchone()[0], 0)
        self.assertEqual(self.web.staff_checkin(self.ids["e1"], badge, staff1, (grant1,)), "confirmed")
        self.assertEqual(self.web.staff_checkin(self.ids["e1"], badge, staff1, (grant1,)), "already-confirmed")
        self.assertEqual(self.reg.store.connection.execute("SELECT checked_in FROM registration").fetchone()[0], 1)

    def test_reference_requires_test_profile(self):
        with self.assertRaises(ValueError):
            Fixture.load(FIXTURE, Config(profile="local"))
        with self.assertRaises(ValueError):
            StaffReference(self.reg.store, self.fixture)
        with self.assertRaises(ValueError):
            RegReference(self.staff.store, self.fixture, self.staff)
