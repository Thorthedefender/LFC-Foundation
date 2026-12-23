"""Manual test pairing remains short-lived, scoped and separate from access tokens."""
from concurrent.futures import ThreadPoolExecutor
from unittest.mock import patch
import unittest

from lfc_foundation.connector import ConnectionClient
from lfc_foundation.connector.manual_pairing import ManualPairing, MAX_ISSUANCES
from lfc_foundation.identity import IdentityError, SubjectBinding
from lfc_foundation.security import TlsClientPolicy
from lfc_foundation.values import new_id

import test_local_connector as fixtures


class ManualTests(unittest.TestCase):
    # Reuse the exact real local TLS fixture (without duplicating its tests).
    setUp = fixtures.ConnectorTests.setUp
    tearDown = fixtures.ConnectorTests.tearDown
    _lane = fixtures.ConnectorTests._lane
    request = fixtures.ConnectorTests.request

    def issue(self, lane=None):
        lane = self.a if lane is None else lane
        directory = self.attendee if lane is self.a else self.staff
        return lane.create_local_code(directory.subject, manual=True).code

    def exchange(self, client, code):
        return self.request("POST", client+"/exchange", data={"code": code})

    def test_real_tls_manual_pair_scope_and_long_token(self):
        a = self.issue()
        s = self.issue(self.s)
        self.assertRegex(a, r"^2[0-9]{8}$")
        self.assertRegex(s, r"^1[0-9]{8}$")
        self.assertEqual(self.exchange("windows-staff", a)[0], 403)
        status, view = self.exchange("android-attendee", a)
        self.assertEqual(status, 200)
        self.assertEqual(view["actor_id"], self.attendee.actor)
        self.assertEqual(view["realm"], "attendee")
        self.assertRegex(view["access_token"], r"^[A-Za-z0-9_-]{43}$")
        self.assertEqual(view["expires_at"], 2600)
        self.assertEqual(self.exchange("android-attendee", a)[0], 403)
        self.assertEqual(self.request("GET", "android-attendee/session", token=a)[0], 403)
        self.assertEqual(self.request("GET", "windows-staff/session", token=view["access_token"])[0], 403)
        self.assertEqual(self.exchange("windows-staff", s)[0], 200)

    def test_five_incorrect_guesses_consume_manual_challenge_only(self):
        code = self.issue()
        wrong = "2" + str((int(code[1:]) + 1) % 100_000_000).zfill(8)
        for _ in range(5):
            self.assertEqual(self.exchange("android-attendee", wrong)[0], 403)
        self.assertEqual(self.exchange("android-attendee", code)[0], 403)
        fresh = self.issue()
        self.assertNotEqual(fresh, code)
        self.assertEqual(self.exchange("android-attendee", fresh)[0], 200)

    def test_correct_after_four_mistakes_and_expiry(self):
        code = self.issue()
        wrong = "2" + str((int(code[1:]) + 1) % 100_000_000).zfill(8)
        for _ in range(4):
            self.assertEqual(self.exchange("android-attendee", wrong)[0], 403)
        self.tick += 119
        self.assertEqual(self.exchange("android-attendee", code)[0], 200)
        fresh = self.issue()
        self.tick += 120
        self.assertEqual(self.exchange("android-attendee", fresh)[0], 403)

    def test_new_manual_or_long_challenge_revokes_previous_alternative(self):
        long = self.a.create_local_code(self.attendee.subject).code
        manual = self.issue()
        self.assertEqual(self.exchange("android-attendee", long)[0], 403)
        replacement = self.issue()
        self.assertNotEqual(replacement, manual)
        self.assertEqual(self.exchange("android-attendee", manual)[0], 403)
        long2 = self.a.create_local_code(self.attendee.subject).code
        self.assertEqual(self.exchange("android-attendee", replacement)[0], 403)
        self.assertEqual(self.exchange("android-attendee", long2)[0], 200)

    def test_atomic_consume_once_even_with_concurrent_requests(self):
        code = self.issue()
        with ThreadPoolExecutor(4) as workers:
            results = list(workers.map(lambda _:self.exchange("android-attendee", code)[0], range(4)))
        self.assertEqual(results.count(200), 1)
        self.assertEqual(results.count(403), 3)

    def test_owning_account_rebinding_denied_and_consumed(self):
        code = self.issue()
        old = self.attendee.binding
        self.attendee.binding = SubjectBinding(new_id(), "attendee", True)
        self.assertEqual(self.exchange("android-attendee", code)[0], 403)
        self.attendee.binding = old
        self.assertEqual(self.exchange("android-attendee", code)[0], 403)

    def test_reference_client_short_code_not_access_token(self):
        client = ConnectionClient(self.server.origin, "windows-staff", "staff",
            "lfc-windows-staff", tls_policy=TlsClientPolicy(ca_file=self.cert), clock=lambda:self.now)
        view = client.pair(self.issue(self.s))
        self.assertEqual(view.actor_id, self.staff.actor)
        self.assertEqual(client.session(), view)
        client.logout()
        with self.assertRaises(IdentityError):
            client.session()

    def test_real_local_operator_tile_issues_manual_code(self):
        import sys
        from pathlib import Path
        sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"scripts"))
        try:
            from native_bench.account_gateway import Gateway
            from native_bench.account_tiles import verify_tiles
            gateway=Gateway(self.server.origin,self.cert,"a"*64,
                {"windows-staff":self.s,"android-attendee":self.a},
                {"windows-staff":self.staff.subject,"android-attendee":self.attendee.subject},self.server)
            verify_tiles(gateway)
        finally:
            sys.path.pop(0)

    def test_only_known_ordinary_lanes_and_explicit_flag(self):
        unknown = self._lane("another-staff", self.staff)
        with self.assertRaises(IdentityError):
            unknown.create_local_code(self.staff.subject, manual=True)
        with self.assertRaises(IdentityError):
            self.a.create_local_code(self.attendee.subject, manual=1)


class ManualWindowTests(unittest.TestCase):
    def test_collision_does_not_reissue_consumed_code(self):
        window = ManualPairing("windows-staff")
        with patch("lfc_foundation.connector.manual_pairing.secrets.randbelow", return_value=123):
            code = window.issue("expected", 1, 120)
            self.assertEqual(code, "100000123")
            self.assertEqual(window.consume(code, 2), "expected")
            with self.assertRaises(IdentityError):
                window.issue("different", 3, 120)
            with self.assertRaises(IdentityError):
                window.consume(code, 4)

    def test_bounded_lifetime_issuance_and_no_raw_code_in_state(self):
        window = ManualPairing("android-staff")
        with patch("lfc_foundation.connector.manual_pairing.secrets.randbelow", side_effect=iter(range(MAX_ISSUANCES))):
            for i in range(MAX_ISSUANCES):
                code = window.issue(i, i, 120)
                self.assertEqual(window.consume(code, i), i)
                self.assertNotIn(code, repr(window.__dict__))
        with self.assertRaises(IdentityError):
            window.issue("overflow", MAX_ISSUANCES, 120)


if __name__ == "__main__":
    unittest.main()
