"""Unambiguous local terminal controls for durable synthetic test accounts."""
import select
import sys
import json


def export_selected_trust(gateway,output,browser=None):
    from account_bench import export_trust
    export_trust(gateway,output)
    print("LFC selected persistent TEST accounts — native HTTPS:",gateway.origin,flush=True)
    print("Independent certificate SHA-256:",gateway.fingerprint,flush=True)
    print("Public Windows certificate:",output/"lfc-public-test-ca.der",flush=True)
    if browser is not None:
        prefix="private-browser" if browser["mode"]=="private" else "onsite-browser"
        cert=output/("lfc-"+prefix+"-ca.der")
        cert.write_bytes(browser["certificate"].read_bytes())
        info={"origin":browser["origin"],"certificate_sha256":browser["fingerprint"],"profile":"synthetic-test","network_scope":browser["network_scope"]}
        (output/(prefix+".json")).write_text(json.dumps(info,indent=2)+"\n")
        realm="attendee + invited Staff" if browser.get("account_realms")==("attendee","staff") else "attendee"
        title=f"Private {realm} Website (approved peers only)" if browser["network_scope"]=="private-peer-allowlist" else f"Onsite {realm} Website (this bench only)"
        print(title+":",browser["origin"],flush=True)
        print("Independent browser certificate SHA-256:",browser["fingerprint"],flush=True)
        print("Public browser certificate:",cert,flush=True)


def selected_menu(gateway,output,training,*,browser=None,data_status=None):
    from .local_staff_terminal import enroll_training
    from .selected_role_terminal import manage_roles
    export_selected_trust(gateway,output,browser)
    print("Synthetic attendee signup/login and invited Staff login. Accounts and free training data persist across sessions.",flush=True)
    print("Pairing, Master, paid checkout and production are not available here. New connection certificate each session.",flush=True)
    while gateway.active():
        print("1 Status | 8 Enroll persistent Staff TEST account (local terminal only) | 9 Review ordinary Staff role | 4 Verify selected databases | 0 Stop",flush=True)
        while gateway.active():
            if select.select([sys.stdin],[],[],.5)[0]:break
        if not gateway.active():break
        choice=sys.stdin.readline().strip()
        if choice in ("","0"):break
        if choice=="1":
            print("Selected TEST account origin:",gateway.origin,"remaining seconds:",gateway.remaining(),flush=True)
        if choice=="4" and data_status is not None:
            try:print(json.dumps(data_status(),indent=2),flush=True)
            except (ValueError,OSError,RuntimeError):print("Selected database verification unavailable; no data changed.",flush=True)
        if choice=="8":
            try:enroll_training(gateway,training)
            except (KeyboardInterrupt,EOFError):print("Training enrollment cancelled.",flush=True)
        if choice=="9":
            try:manage_roles(gateway,training)
            except (KeyboardInterrupt,EOFError):print("Role review cancelled.",flush=True)
    print("Selected TEST session stopping; owning accounts remain in selected databases.",flush=True)
