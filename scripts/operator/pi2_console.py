#!/usr/bin/env python3
"""Local/SSH terminal console for an extracted signed LFC Pi test kit.

Runs only the two existing test wrappers, in private scratch. Does not modify
the signed kit, install clients, enroll real devices, or operate real services.
"""
from argparse import ArgumentParser
from datetime import datetime, timezone
from ipaddress import IPv4Address, IPv4Network
from hashlib import file_digest
import re
from pathlib import Path
from threading import Thread
from time import sleep
from uuid import uuid4
import os
import fcntl
import stat
import signal
import subprocess
import sys
import tempfile

NETWORKS = tuple(IPv4Network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"))
WRAPPERS = {"diagnostic": "run-pi2-update-test.sh", "bench": "run-pi2-native-bench.sh"}


def private_ip(raw):
    addr = IPv4Address(raw.strip())
    if not any(addr in n and addr not in (n.network_address, n.broadcast_address) for n in NETWORKS):
        raise ValueError("An explicit private LAN IPv4 address is required.")
    return str(addr)


def bench_args(bind, clients, output):
    host = private_ip(bind)
    allow = tuple(private_ip(x) for x in clients)
    if not 1 <= len(allow) <= 8 or len(set(allow)) != len(allow) or host in allow:
        raise ValueError("Provide 1–8 distinct client IPv4 addresses, different from the Pi.")
    if not output.is_absolute() or output.exists() or output.is_symlink():
        raise ValueError("A new absolute output directory is required.")
    result = ["--bind", host]
    for addr in allow:
        result += ["--client", addr]
    return result + ["--output", str(output), "--lifetime", "900"]


class KitIntegrityError(ValueError):
    pass


def check_kit(kit):
    """Read-only diagnosis; the signed wrapper still runs its mandatory checks."""
    manifest = kit / "SHA256SUMS.txt"
    if not manifest.is_file() or manifest.is_symlink() or not 1 <= manifest.stat().st_size <= 65536:
        raise KitIntegrityError("Missing or invalid kit checksum list. Re-extract the original ZIP.")
    names, failed = set(), []
    try:
        lines = manifest.read_text(encoding="ascii").splitlines()
        for line in lines:
            match = re.fullmatch(r"([a-f0-9]{64})  ([A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.-]+)*)", line)
            if not match:
                raise KitIntegrityError("Invalid checksum list entry. Re-extract the original ZIP.")
            expected, name = match.groups()
            parts = name.split("/")
            if name in names or any(part in (".", "..") for part in parts):
                raise KitIntegrityError("Invalid checksum path. Re-extract the original ZIP.")
            names.add(name)
            path = kit
            for part in parts:
                path = path / part
                if path.is_symlink():
                    break
            else:
                if path.is_file() and path.stat().st_size <= 64*1024*1024:
                    with path.open("rb") as source:
                        if file_digest(source, "sha256").hexdigest() == expected:
                            continue
            failed.append(name)
        if not set(WRAPPERS.values()).issubset(names):
            raise KitIntegrityError("Incomplete checksum list. Re-extract the original ZIP.")
    except (OSError, UnicodeError) as exc:
        raise KitIntegrityError("Could not verify kit files. Re-extract the original ZIP.") from exc
    if failed:
        raise KitIntegrityError("Checksum FAILED: "+", ".join(failed[:12])+("; additional failures" if len(failed)>12 else "")+
                                ". Restore exact files from the original ZIP; never regenerate checksums.")
    return f"Matched {len(names)} listed file checksums. Signed wrapper verification is still required."


def safe_tail(path, limit=8192):
    if not path.is_file():
        return "(No log yet.)"
    with path.open("rb") as stream:
        stream.seek(max(0, path.stat().st_size-limit))
        value = stream.read(limit).decode("utf-8", errors="replace")
    return "".join(c if c.isprintable() or c in "\n\t" else "?" for c in value)


class TestRun:
    def __init__(self, kit, kind, args, output=None, *, home=None):
        if kind not in WRAPPERS or (kind == "diagnostic" and args):
            raise ValueError("Unsupported synthetic test.")
        script = kit / WRAPPERS[kind]
        if not script.is_file() or script.is_symlink():
            raise ValueError("Extract the full signed LFC Pi test kit first.")
        self.kind, self.output = kind, output
        self.root = Path(tempfile.mkdtemp(prefix="lfc-console-", dir=home or Path.home()))
        self.scratch = self.root / "scratch"
        self.scratch.mkdir(mode=0o700)
        self.log = self.root / "console.log"
        self.child_log = self.root / "provider-startup.log"
        env = dict(os.environ, TMPDIR=str(self.scratch))
        with self.log.open("xb") as stream:
            os.fchmod(stream.fileno(), 0o600)
            self.process = subprocess.Popen(["bash", str(script), *args], cwd=kit, env=env,
                                            stdout=stream, stderr=subprocess.STDOUT,
                                            stdin=subprocess.DEVNULL, start_new_session=True)
        self.watcher = Thread(target=self._collect_child_log, daemon=True)
        self.watcher.start()

    def _collect_child_log(self):
        # Open the log while the child exists. An open FD remains readable after
        # the signed fixture removes its temporary path. Never copy proof files.
        source = None
        while self.process.poll() is None and source is None:
            for path in self.scratch.glob("lfc-native-bench-*/provider/child-log.txt"):
                try:
                    source = path.open("rb")
                except FileNotFoundError:
                    continue
                break
            if source is None:
                sleep(.025)
        if source is None:
            return
        with source, self.child_log.open("xb") as dest:
            os.fchmod(dest.fileno(), 0o600)
            remaining = 65536
            while remaining:
                chunk = source.read(min(4096, remaining))
                if chunk:
                    dest.write(chunk)
                    dest.flush()
                    remaining -= len(chunk)
                elif self.process.poll() is not None:
                    break
                else:
                    sleep(.05)

    def status(self):
        rc = self.process.poll()
        if rc is None:
            if self.output and all((self.output / name).is_file() for name in (
                "attendee-staff-android.json", "staff-windows.json", "owner-android.json", "owner-windows.json"
            )):
                return "Fixture process running; public profiles exported (not independent health proof)."
            return "Test process running; preparing/diagnosing."
        self.watcher.join(timeout=1)
        return f"Test process exited with code {rc}; review logs for exact outcome."

    def stop(self):
        if self.process.poll() is not None:
            return self.status()
        try:
            os.killpg(self.process.pid, signal.SIGINT)
        except ProcessLookupError:
            return self.status()
        try:
            self.process.wait(timeout=30)
        except subprocess.TimeoutExpired:
            return "Still stopping; wait and check status. No forced kill."
        return self.status()

    def logs(self):
        return ("--- Console ---\n" + safe_tail(self.log) +
                "\n--- Temporary provider startup (private; redact before sharing) ---\n" +
                safe_tail(self.child_log))


class OperatorController:
    """Shared synthetic operator action model; one live frontend per local user."""
    def __init__(self, kit, *, home=None):
        self.kit = Path(kit).resolve(strict=True)
        self.home = Path(home or Path.home()).resolve(strict=True)
        if not all((self.kit / name).is_file() and not (self.kit / name).is_symlink()
                   for name in (*WRAPPERS.values(), "SHA256SUMS.txt")):
            raise ValueError("Open the extracted signed Pi kit directory first.")
        lock = self.home / ".lfc-synthetic-console.lock"
        fd = os.open(lock, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
        try:
            info = os.fstat(fd)
            if not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o077:
                raise ValueError("Unsafe local operator lock.")
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError as exc:
                raise ValueError("Another updated LFC test console is active. Close it first.") from exc
        except BaseException:
            os.close(fd)
            raise
        self._lock, self.last = fd, None

    def _idle(self):
        if self._lock is None:
            raise ValueError("Console closed.")
        if self.last and self.last.process.poll() is None:
            raise ValueError("A test is already running; stop it first.")

    def verify_kit(self):
        return check_kit(self.kit)

    def start_diagnostic(self):
        self._idle()
        self.verify_kit()
        self.last = TestRun(self.kit, "diagnostic", [], home=self.home)

    def start_bench(self, bind, clients):
        self._idle()
        self.verify_kit()
        label = datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S") + "-" + uuid4().hex[:8]
        output = self.home / ("lfc-test-session-" + label)
        args = bench_args(bind, clients, output)
        self.last = TestRun(self.kit, "bench", args, output, home=self.home)

    def status(self):
        if self.last is None:
            return "No test launched by this console."
        text = self.last.status()
        if self.last.output:
            text += f"\nPublic connection profile folder: {self.last.output}"
            text += "\nProof subfolders are private. Compare the full CA SHA-256 printed in local logs."
        return text + f"\nPrivate log folder: {self.last.root}"

    def logs(self):
        return self.last.logs() if self.last else "No test has been started."

    def stop(self):
        return self.last.stop() if self.last else "No test to stop."

    def close(self):
        if self._lock is None:
            return True
        if self.last and self.last.process.poll() is None:
            self.stop()
            if self.last.process.poll() is None:
                return False
        os.close(self._lock)
        self._lock = None
        return True


def dashboard(kit):
    if os.geteuid() == 0:
        raise ValueError("Run as ordinary user, not sudo.")
    controller = OperatorController(kit)
    print("LFC PRIVATE SYNTHETIC TEST CONSOLE — no production controls")
    try:
        while True:
            print("\n[1] Signed updater/rollback     [2] Start connected test bench")
            print("[3] Status and connection files [4] View local logs")
            print("[5] Stop this console's test    [6] Exit")
            print("[7] Verify kit file checksums")
            choice = input("Choose tile: ").strip()
            try:
                if choice == "1":
                    controller.start_diagnostic()
                    print("Started diagnostic. Use tile 3 for status, tile 4 for logs.")
                elif choice == "2":
                    host = input("Pi private IPv4: ")
                    clients = input("Phone/PC IPv4 addresses, separated by spaces: ").split()
                    if input(f"Start isolated 15-minute test for {', '.join(clients)}? [y/N] ").lower() != "y":
                        continue
                    controller.start_bench(host, clients)
                    print("Started bench. Use tile 3 for status, tile 4 for logs.")
                elif choice == "3":
                    print(controller.status())
                elif choice == "4":
                    print(controller.logs())
                elif choice == "5":
                    print(controller.stop())
                elif choice == "7":
                    print(controller.verify_kit())
                elif choice == "6":
                    if controller.close():
                        return
                    print("Still stopping; wait and check status.")
                else:
                    print("Choose a numbered tile.")
            except (ValueError, OSError) as exc:
                print(exc)
    except (EOFError, KeyboardInterrupt):
        if not controller.close():
            print("\nTest still stopping; fixture has its own expiry.")
        print("\nConsole closed. Signed kit and prior data unchanged.")
    finally:
        controller.close()


def main():
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("--kit", type=Path, default=Path.cwd())
    args = parser.parse_args()
    try:
        dashboard(args.kit.resolve(strict=True))
    except (ValueError, OSError) as exc:
        print(f"Console unavailable: {exc}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
