"""Local signed TEST selected-generation account witness (no physical or CI IO)."""
from contextlib import contextmanager
from hashlib import sha256
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Thread
from time import time
from urllib.request import Request, urlopen
from urllib.error import HTTPError
import json
import os
import ssl
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT/"src"), str(ROOT/"scripts"), str(ROOT/"tests")]

from credential_generation_activation_integration import CredentialScenario
from generation_activation_integration import files, manifest_at
from provision_test_signing import provision_test_signing
from ecosystem_release import assemble, verify
from bench_update.cache import CHANNEL
from bench_update.ci_evidence import prepare, sign, digest
from bench_update.reviewed_adapter import LANES
from connected_bench_supervisor import watcher_lock
from lfc_foundation.ecosystem.manifest import ReleaseError, parse_release
from lfc_foundation.values import encode_canonical
from native_bench.selected_credentials import sealed_selected_credentials, open_selected_credentials
from stable_test_signing_supervisor_integration import HOST
from test_ci_gate import Reader, POLICY

HANDLE = "test-selected-witness"
PASSWORD = "Synthetic only test credential 71!"
NEW = "Synthetic only rotated credential 82!"
SEED = bytes(range(32))  # public deterministic test vector, never real MFA


def paths(release):
    data = parse_release((release/"manifest.json").read_bytes())
    rows = {row["id"]: row["name"] for row in data["artifacts"]}
    return {name: release/rows[lane] for name, lane in LANES.items()}


@contextmanager
def serving(server, cert, prefix):
    with server:
        thread = Thread(target=server.serve_forever, daemon=True)
        thread.start()
        ssl_context = ssl.create_default_context(cafile=str(cert))
        def call(cmd, body, status, token=None):
            headers = {"Content-Type": "application/json"}
            if token:
                headers["Authorization"] = "Bearer "+token
            req = Request(f"https://127.0.0.1:{server.server_port}/{prefix}/v1/{cmd}",
                          data=encode_canonical(body), headers=headers)
            try:
                with urlopen(req, timeout=10, context=ssl_context) as res:
                    assert res.status == status, (prefix, cmd, res.status)
                    return json.load(res)
            except HTTPError as err:
                assert err.code == status, (prefix, cmd, err.code, status)
                return json.load(err)
        try:
            yield call
        finally:
            server.shutdown()
            thread.join(3)


def child(fd, release, phase, epoch, cert, key):
    providers = paths(release)
    stores = open_selected_credentials(fd, release, providers)
    sys.path[:0] = [str(p) for p in providers.values()]
    from lfc_foundation.data import LocalStore, StoreConfig
    from lfc_foundation.security import SecretValue, TlsServerPolicy
    from lfc_foundation.values import new_id
    from staff_system.domain import EventScope, StaffRepository
    from staff_system.identity.local_mfa import otp
    from staff_system.identity.local_server import LocalCredentialServer as StaffServer, LocalCredentialProvider as StaffProvider
    from reg_system.identity.local_server import LocalCredentialServer as RegServer, LocalCredentialProvider as RegProvider
    from native_bench.local_staff_providers import StaffTraining
    clock = lambda: epoch
    def code():
        return otp(SEED, clock()//30)
    tls = TlsServerPolicy(cert, key)
    if phase == "create":
        # A local test-only event and explicit invitation, not a generic
        # production enrollment path and never a network reviewer grant.
        org, con, venue, event = (new_id() for _ in range(4))
        scope = EventScope(org, event)
        with LocalStore(StoreConfig(stores.staff, "LFC-Staff-System", "test")) as store:
            r = StaffRepository(store)
            r.create_organization(org, "Synthetic selected account test")
            r.create_convention(org, con, "Synthetic convention")
            r.create_venue(org, venue, "Synthetic venue")
            r.create_edition(scope, con, venue, "Synthetic edition",
                             "2026-01-01T00:00:00.000Z", "2030-01-01T00:00:00.000Z")
            r.transition(scope, 0, "published")
        StaffTraining(stores.staff, scope, stores.staff_wrap_key, clock).enroll(
            HANDLE, SecretValue(PASSWORD.encode()), SecretValue(SEED), SecretValue(code().encode()), "volunteer")
    with serving(RegServer(RegProvider(stores.reg, profile="test", clock=clock), tls, profile="test"), cert, "local-attendee") as reg:
        client = "android-attendee"
        if phase == "create":
            reg("create", {"handle": HANDLE, "password": PASSWORD}, 201)
        if phase == "rotate":
            grant = reg("login", {"handle": HANDLE, "password": PASSWORD, "client": client}, 200)["access_token"]
            reg("account", {"client": "website-attendee"}, 403, grant)
            assert reg("account", {"client": client}, 200, grant)["handle"] == HANDLE
            reg("change-password", {"client": client, "current_password": PASSWORD, "new_password": NEW}, 200, grant)
            reg("account", {"client": client}, 403, grant)
        elif phase == "reopen":
            grant = reg("login", {"handle": HANDLE, "password": NEW, "client": client}, 200)["access_token"]
            assert reg("account", {"client": client}, 200, grant)["handle"] == HANDLE
            reg("logout", {"client": client}, 200, grant)
            reg("account", {"client": client}, 403, grant)
    with serving(StaffServer(StaffProvider(stores.staff, stores.staff_wrap_key, profile="test", clock=clock), tls, profile="test"), cert, "local-staff") as staff:
        if phase == "create":
            staff("login", {"handle": HANDLE, "password": PASSWORD, "otp": code(), "client": "windows-staff"}, 403)
        elif phase == "rotate":
            client = "windows-staff"
            grant = staff("login", {"handle": HANDLE, "password": PASSWORD, "otp": code(), "client": client}, 200)["access_token"]
            assert staff("account", {"client": client}, 200, grant)["handle"] == HANDLE
            staff("account", {"client": "android-staff"}, 403, grant)
            # Logout proves the original enrollment survives a fresh process.
            staff("logout", {"client": client}, 200, grant)
            staff("account", {"client": client}, 403, grant)
        elif phase == "reopen":
            client = "android-staff"
            grant = staff("login", {"handle": HANDLE, "password": PASSWORD, "otp": code(), "client": client}, 200)["access_token"]
            assert staff("account", {"client": client}, 200, grant)["handle"] == HANDLE
            staff("logout", {"client": client}, 200, grant)
            staff("account", {"client": client}, 403, grant)
    print("PASS: owning loopback credential providers", phase, flush=True)


def denied(operation):
    try:
        operation()
    except (ValueError, OSError, ReleaseError):
        return
    raise AssertionError("Invalid selected credential context accepted")


def run(old_recipe, anchor_recipe, current_recipe):
    with TemporaryDirectory(prefix="lfc-selected-credential-", dir="/tmp") as td:
        root = Path(td)
        private = root/"keys"
        pins = provision_test_signing(private, confirm_test_only=True)
        public, p256 = private/"release-ed25519.pub", private/"native-p256.pub"
        ed_key = private/"release-ed25519.seed"
        opts = {"test_ed25519_key": ed_key, "test_ed25519_public_sha256": pins["ed25519_public_sha256"],
                "test_p256_key": private/"native-p256.scalar", "test_p256_public_sha256": pins["p256_public_sha256"]}
        first, anchor, current = (root/f"sequence{i}" for i in (1, 2, 3))
        for seq, recipe, directory in zip((1, 2, 3), (old_recipe, anchor_recipe, current_recipe), (first, anchor, current)):
            assemble(recipe, directory, CHANNEL, HOST, seq, **opts)
            verify(directory, public, CHANNEL, HOST, require_native_receipts=True, p256_key=p256, require_p256=True)
        policy = encode_canonical(POLICY)
        def approved(directory):
            manifest = manifest_at(directory)
            review, signed = root/("review-"+directory.name), root/("signed-"+directory.name)
            common = (directory, HOST, public.read_bytes(), pins["ed25519_public_sha256"], policy, digest(policy), manifest, manifest, True)
            evidence = prepare(*common, [{"workflow_id":42, "run_id":200, "attempt":1}], Reader(), review)
            sign(*common, review, digest(evidence), ed_key, Reader(), signed)
            return {**files(directory), **files(signed)}
        anchor_payload, current_payload = approved(anchor), approved(current)
        cert, key = root/"cert.pem", root/"key.pem"
        subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-sha256", "-keyout", str(key),
                        "-out", str(cert), "-days", "1", "-subj", "/CN=synthetic-selected",
                        "-addext", "subjectAltName=IP:127.0.0.1", "-addext", "basicConstraints=critical,CA:TRUE"],
                       check=True, capture_output=True, timeout=20)
        key.chmod(0o600)
        s = CredentialScenario(root/"host", first, anchor, public, cert, key, anchor_payload)
        binding = sha256((s.host/"host-binding.json").read_bytes()).hexdigest()
        epoch = int(time())
        def session(supervisor, phase, offset):
            with supervisor.session_release(inherit_lock=True) as (release, lease):
                args = (s.host, s.cache.root, s.cache.key, HOST, binding, release, s.evidence, lease)
                def wrong(index, value):
                    altered = list(args)
                    altered[index] = value
                    with sealed_selected_credentials(*altered):
                        pass
                denied(lambda: wrong(6, "0"*64))
                denied(lambda: wrong(5, first))
                denied(lambda: wrong(7, -1))
                with sealed_selected_credentials(*args) as fd:
                    incorrect = paths(release)
                    incorrect["reg"] = paths(first)["reg"]
                    denied(lambda: open_selected_credentials(os.dup(fd), release, incorrect))
                    child_args = [sys.executable, str(Path(__file__).resolve()), "child", str(fd), str(release),
                                  phase, str(epoch+offset), str(cert), str(key)]
                    result = subprocess.run(child_args, pass_fds=(fd, lease), capture_output=True, text=True, timeout=45)
                    if result.returncode:
                        raise AssertionError(result.stderr)
                    print(result.stdout, end="", flush=True)
                assert supervisor.tick()[0] == "session-active"
            s.assert_original()
        with watcher_lock(s.host):
            runtime, supervisor = s.build(s.evidence)
            try:
                assert supervisor.tick()[0] == "activated"
                session(supervisor, "create", 0)
                session(supervisor, "rotate", 30)
                s.source.files = current_payload
                outcome, report = supervisor.tick()
                assert outcome == "activated" and report["current"]["sequence"] == 3, (outcome, report)
            finally:
                runtime.stop()
        with watcher_lock(s.host):
            runtime, supervisor = s.build(s.evidence)
            try:
                assert supervisor.tick()[0] == "current"
                session(supervisor, "reopen", 60)
            finally:
                runtime.stop()
        s.assert_original()
        print("PASS: committed generation only, lease exclusion, wrong evidence/release/provider denial, linked successor and restart retain owning credentials", flush=True)


if __name__ == "__main__":
    if sys.argv[1] == "child":
        child(int(sys.argv[2]), Path(sys.argv[3]), sys.argv[4], int(sys.argv[5]), Path(sys.argv[6]), Path(sys.argv[7]))
    else:
        run(*(Path(x).resolve() for x in sys.argv[1:]))
