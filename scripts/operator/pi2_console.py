#!/usr/bin/env python3
"""Local/SSH terminal console for an extracted signed LFC Pi test kit.

Runs only the two existing test wrappers, in private scratch. Does not modify
the signed kit, install clients, enroll real devices, or operate real services.
"""
from argparse import ArgumentParser
from datetime import datetime, timezone
from ipaddress import IPv4Address, IPv4Network
from pathlib import Path
from threading import Thread
from time import sleep
from uuid import uuid4
import os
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


def dashboard(kit):
    if os.geteuid() == 0:
        raise ValueError("Run as ordinary user, not sudo.")
    if not all((kit / name).is_file() and not (kit / name).is_symlink()
               for name in (*WRAPPERS.values(), "SHA256SUMS.txt")):
        raise ValueError("Open the extracted signed Pi kit directory, then launch the console.")
    last = None
    print("LFC PRIVATE SYNTHETIC TEST CONSOLE — no production controls")
    try:
        while True:
            print("\n[1] Signed updater/rollback     [2] Start connected test bench")
            print("[3] Status and connection files [4] View local logs")
            print("[5] Stop this console's test    [6] Exit")
            choice = input("Choose tile: ").strip()
            if choice in ("1", "2"):
                if last and last.process.poll() is None:
                    print("A test is already running. Stop it first or view status.")
                    continue
                if choice == "1":
                    last = TestRun(kit, "diagnostic", [])
                else:
                    try:
                        host = input("Pi private IPv4: ")
                        clients = input("Phone/PC IPv4 addresses, separated by spaces: ").split()
                        label = datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S") + "-" + uuid4().hex[:8]
                        output = Path.home() / ("lfc-test-session-" + label)
                        args = bench_args(host, clients, output)
                        if input(f"Start isolated 15-minute test for {', '.join(clients)}? [y/N] ").lower() != "y":
                            continue
                        last = TestRun(kit, "bench", args, output)
                    except ValueError as exc:
                        print(exc)
                        continue
                print(f"Started {last.kind}. Use tile 3 for status, tile 4 for logs.")
            elif choice == "3":
                if last:
                    print(last.status())
                    if last.output:
                        print("Public connection profile folder:", last.output)
                        print("The proof subfolders are private. View the full public CA fingerprint in tile 4.")
                    print("Private log folder:", last.root)
                else:
                    print("No test launched by this console.")
            elif choice == "4":
                print(last.logs() if last else "No test has been started.")
            elif choice == "5":
                print(last.stop() if last else "No test to stop.")
            elif choice == "6":
                if last and last.process.poll() is None:
                    print(last.stop())
                    if last.process.poll() is None:
                        continue
                return
            else:
                print("Choose a numbered tile.")
    except (EOFError, KeyboardInterrupt):
        if last and last.process.poll() is None:
            print("\n" + last.stop())
        print("\nConsole closed. Signed kit and prior data unchanged.")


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
