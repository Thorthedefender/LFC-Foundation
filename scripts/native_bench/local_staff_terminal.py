"""Explicit local TTY training enrollment; never an HTTP or tile route."""
from base64 import b32encode
from getpass import getpass,GetPassWarning
from secrets import token_bytes
import sys,warnings


def enroll_training(gateway,training):
    if not gateway.active() or not sys.stdin.isatty() or not sys.stdout.isatty():
        print("Local interactive terminal required; no redirected enrollment.",flush=True);return
    from lfc_foundation.security import SecretValue
    from staff_system.domain import DomainError
    from .local_staff_gateway import HANDLE,ROLES
    persistent=getattr(training,"persistent",False) is True
    print(("Persistent selected TEST accounts only." if persistent else "Disposable synthetic accounts only.")+" No real names, passwords, or authenticator entries.",flush=True)
    print("This creates a new training invitation with two isolated fixture reviewers. It cannot grant administrative authority.",flush=True)
    if input("Type TRAINING to continue: ")!="TRAINING":return
    handle=input("Training login (test-...): ").strip().lower()
    if not HANDLE.fullmatch(handle):print("Use a test- handle.",flush=True);return
    print("1 volunteer | 2 registration desk | 3 badge operator",flush=True)
    choice=input("Ordinary training role: ").strip()
    role={"1":ROLES[0],"2":ROLES[1],"3":ROLES[2]}.get(choice)
    if role is None:return
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("error",GetPassWarning)
            password=getpass("New synthetic password (15+ characters): ")
            confirm=getpass("Repeat synthetic password: ")
            if password!=confirm or len(password)<15:
                print("Password mismatch or too short; no account enrolled.",flush=True);return
            seed=token_bytes(32)
            print("Add a temporary LFC TEST entry to your authenticator (TOTP, SHA1, 6 digits, 30 seconds).",flush=True)
            print("Do not share or capture the temporary QR or seed. "+("Keep the TEST authenticator entry for later selected sessions." if persistent else "Remove the authenticator entry after testing."),flush=True)
            choice=input("Scan authenticator QR [Enter], or type M for manual seed: ").strip().upper()
            if choice not in ("","M"):
                print("Training enrollment cancelled.",flush=True);return
            if choice=="M":
                print("One-time local training seed:",b32encode(seed).decode("ascii").rstrip("="),flush=True)
            else:
                from .training_totp_qr import terminal
                print(terminal(handle,seed),flush=True)
            code=getpass("Current six-digit authenticator code: ")
        if not gateway.active():
            print("Bench expired; no account enrolled. Remove the temporary authenticator entry.",flush=True);return
        training.enroll(handle,SecretValue(password.encode("utf-8")),SecretValue(seed),SecretValue(code.encode("ascii")),role)
        print("Synthetic training account enrolled. Wait for the next authenticator code before signing in.",flush=True)
    except (DomainError,ValueError,UnicodeError,OSError,GetPassWarning):
        print("Training enrollment did not complete. Remove the temporary authenticator entry and retry locally.",flush=True)
