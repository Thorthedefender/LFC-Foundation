"""Exercise the account lifetime and per-request signed owner device gate."""
import unittest
from concurrent.futures import ThreadPoolExecutor
from hashlib import sha256

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

from lfc_foundation.config import Config
from lfc_foundation.identity import (
    ACCOUNT_ACCESS_SECONDS, IdentityError, OwnerBinding, OwnerIdentityValidator,
    OwnerTestIssuer, OwnerTrust, SubjectBinding, SyntheticAuthority, TrustPolicy,
    account_trust, account_validator,
)
from lfc_foundation.identity.owner_device import OwnerDevice, OwnerDeviceGate
from lfc_foundation.values import new_id

TEST = Config(profile="test")
ISS = "https://lfc.synthetic.invalid"
OWNER = "lfc-owner-windows-api"
PEER = "fd12:3456::10"
REQUEST = sha256(b"synthetic exact request").hexdigest()


class Directory:
    def __init__(self, subject, binding):
        self.subject, self.binding = subject, binding

    def resolve(self, issuer, subject):
        return self.binding if issuer == ISS and subject == self.subject else None


class AccountConnectionTests(unittest.TestCase):
    def test_account_bound_exact_life_and_revocation(self):
        for realm in ("attendee", "staff"):
            with self.subTest(realm=realm):
                clock = [1000]
                policy = account_trust(ISS, "lfc-" + realm + "-native", realm,
                                       staff_acr="urn:lfc:test:mfa" if realm == "staff" else None)
                self.assertEqual(policy.max_access_seconds, 1600)
                subject, actor = new_id(), new_id()
                issuer = SyntheticAuthority(TEST, policy, clock=lambda: clock[0])
                pair = issuer.issue(subject)
                directory = Directory(subject, SubjectBinding(actor, realm, True))
                validator = account_validator(policy, issuer, directory, clock=lambda: clock[0])
                principal = validator.authenticate(pair.access)
                self.assertEqual((principal.actor_id, principal.realm, principal.expires_at),
                                 (actor, realm, 1000 + ACCOUNT_ACCESS_SECONDS))
                clock[0] += 1599
                self.assertEqual(validator.authenticate(pair.access).actor_id, actor)
                clock[0] += 1
                with self.assertRaises(IdentityError):
                    validator.authenticate(pair.access)
                fresh = issuer.issue(subject)
                issuer.revoke(fresh.family_id)
                with self.assertRaises(IdentityError):
                    validator.authenticate(fresh.access)
                directory.binding = SubjectBinding(actor, realm, False)
                with self.assertRaises(IdentityError):
                    validator.authenticate(issuer.issue(subject).access)

    def test_exact_audience_and_realm(self):
        policy = account_trust(ISS, "lfc-attendee-android", "attendee")
        with self.assertRaises(IdentityError):
            account_trust(ISS, OWNER, "owner")
        with self.assertRaises(IdentityError):
            account_trust(ISS, OWNER, "attendee")
        subject = new_id()
        directory = Directory(subject, SubjectBinding(new_id(), "attendee", True))
        issuer = SyntheticAuthority(TEST, policy, clock=lambda: 1000)
        pair = issuer.issue(subject)
        claims = issuer.inspect(pair.access)
        class Inspector:
            def inspect(self, token):
                return {**claims, "aud": [policy.audience, "lfc-staff-api"]}
        with self.assertRaises(IdentityError):
            account_validator(policy, Inspector(), directory, clock=lambda: 1000).authenticate(pair.access)
        with self.assertRaises(IdentityError):
            account_validator(TrustPolicy(ISS, policy.audience, "attendee"), issuer, directory)
        directory.binding = SubjectBinding(new_id(), "staff", True)
        with self.assertRaises(IdentityError):
            account_validator(policy, issuer, directory, clock=lambda: 1000).authenticate(pair.access)


class OwnerDeviceTests(unittest.TestCase):
    def setUp(self):
        self.now = 1000
        self.monotonic = 10
        self.actor, self.subject, self.device_id = new_id(), new_id(), new_id()
        trust = OwnerTrust(ISS, OWNER, "urn:lfc:test:owner-mfa")
        self.issuer = OwnerTestIssuer(TEST, trust, clock=lambda: self.now)
        self.dir = Directory(self.subject, OwnerBinding(self.actor, True))
        self.token = self.issuer.issue(self.subject, "owner.status.read")
        self.identity = OwnerIdentityValidator(trust, self.issuer, self.dir, clock=lambda: self.now)
        self.private = ec.generate_private_key(ec.SECP256R1())
        self.der = self.private.public_key().public_bytes(serialization.Encoding.DER,
                                                         serialization.PublicFormat.SubjectPublicKeyInfo)
        self.device = OwnerDevice(self.device_id, self.actor, OWNER, PEER, self.der)
        self.gate = OwnerDeviceGate(TEST, self.identity, [self.device], clock=lambda: self.monotonic)

    def start(self, *, peer=PEER, token=None, request=REQUEST):
        return self.gate.start(self.device_id, peer, token or self.token, request)

    def verify(self, challenge, signing=None, *, peer=PEER, token=None, request=REQUEST):
        signature = (signing or self.private).sign(challenge.message, ec.ECDSA(hashes.SHA256()))
        return self.gate.verify(challenge.challenge_id, peer, token or self.token, request, signature)

    def test_valid_key_normalized_ipv6_exact_proof_and_replay(self):
        challenge = self.start(peer="fd12:3456:0:0:0:0:0:10")
        self.assertIn(self.device.fingerprint.encode(), challenge.message)
        self.assertNotIn(self.token.encode(), challenge.message)
        self.assertNotIn(self.token, repr(challenge))
        self.assertNotIn(PEER, repr(self.device))
        self.assertEqual(self.verify(challenge).actor_id, self.actor)
        with self.assertRaises(IdentityError):
            self.verify(challenge)

    def test_wrong_key_address_and_request_are_denied(self):
        for kwargs in ({"signing": ec.generate_private_key(ec.SECP256R1())},
                       {"peer": "fd12:3456::11"},
                       {"request": sha256(b"other").hexdigest()},
                       {"token": self.issuer.issue(self.subject, "owner.status.read")}):
            with self.subTest(kwargs=list(kwargs)):
                challenge = self.start()
                with self.assertRaises(IdentityError):
                    self.verify(challenge, **kwargs)
                with self.assertRaises(IdentityError):
                    self.verify(challenge)
        for address in ("127.0.0.1", "::ffff:192.0.2.1", "fe80::1%eth0", "::1", "::", "ff01::1"):
            with self.subTest(address=address), self.assertRaises(IdentityError):
                self.start(peer=address)

    def test_expiry_revocation_and_current_owner_binding(self):
        challenge = self.start()
        self.monotonic += 60
        with self.assertRaises(IdentityError):
            self.verify(challenge)
        challenge = self.start()
        self.issuer.revoke(self.token)
        with self.assertRaises(IdentityError):
            self.verify(challenge)
        self.token = self.issuer.issue(self.subject, "owner.status.read")
        challenge = self.start()
        self.dir.binding = OwnerBinding(self.actor, False)
        with self.assertRaises(IdentityError):
            self.verify(challenge)
        self.dir.binding = OwnerBinding(self.actor, True)
        challenge = self.start()
        self.gate.revoke(self.device_id)
        with self.assertRaises(IdentityError):
            self.verify(challenge)
        with self.assertRaises(IdentityError):
            self.start()

    def test_concurrent_challenge_one_winner(self):
        challenge = self.start()
        def attempt(_):
            try:
                self.verify(challenge)
                return True
            except IdentityError:
                return False
        with ThreadPoolExecutor(max_workers=8) as pool:
            self.assertEqual(sum(pool.map(attempt, range(16))), 1)

    def test_inventory_bounds_test_only_and_device_curve(self):
        with self.assertRaises(IdentityError):
            OwnerDeviceGate(Config(), self.identity, [self.device])
        with self.assertRaises(IdentityError):
            OwnerDeviceGate(TEST, self.identity, [self.device, self.device])
        with self.assertRaises(IdentityError):
            OwnerDevice(new_id(), self.actor, OWNER, PEER, b"not DER")
        p384 = ec.generate_private_key(ec.SECP384R1()).public_key().public_bytes(
            serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
        with self.assertRaises(IdentityError):
            OwnerDevice(new_id(), self.actor, OWNER, PEER, p384)
        gate = OwnerDeviceGate(TEST, self.identity, [self.device],
                               clock=lambda: self.monotonic, capacity=1)
        gate.start(self.device_id, PEER, self.token, REQUEST)
        with self.assertRaises(IdentityError):
            gate.start(self.device_id, PEER, self.token, REQUEST)
        self.monotonic += 60
        gate.start(self.device_id, PEER, self.token, REQUEST)
