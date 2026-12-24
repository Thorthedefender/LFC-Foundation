"""Unambiguous local terminal controls for durable synthetic test accounts."""
import select
import sys


def selected_menu(gateway,output,training):
    from account_bench import export_trust
    from .local_staff_terminal import enroll_training
    export_trust(gateway,output)
    print("LFC selected persistent TEST accounts (native account login only):",gateway.origin,flush=True)
    print("Independent certificate SHA-256:",gateway.fingerprint,flush=True)
    print("Public Windows certificate:",output/"lfc-public-test-ca.der",flush=True)
    print("Synthetic attendee signup/login and invited Staff login. Accounts and free training data persist across sessions.",flush=True)
    print("Pairing, Master, paid checkout and production are not available here. New connection certificate each session.",flush=True)
    while gateway.active():
        print("1 Status | 8 Enroll persistent Staff TEST account (local terminal only) | 0 Stop",flush=True)
        while gateway.active():
            if select.select([sys.stdin],[],[],.5)[0]:break
        if not gateway.active():break
        choice=sys.stdin.readline().strip()
        if choice in ("","0"):break
        if choice=="1":
            print("Selected TEST account origin:",gateway.origin,"remaining seconds:",gateway.remaining(),flush=True)
        if choice=="8":
            try:enroll_training(gateway,training)
            except (KeyboardInterrupt,EOFError):print("Training enrollment cancelled.",flush=True)
    print("Selected TEST session stopping; owning accounts remain in selected databases.",flush=True)
