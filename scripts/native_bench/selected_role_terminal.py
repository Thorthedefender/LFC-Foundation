"""Local selected TEST ordinary-role review UI, no privileged network route."""
import sys
from datetime import datetime,timezone


def manage_roles(gateway,training):
    if not gateway.active() or not sys.stdin.isatty() or not sys.stdout.isatty():
        print("Local interactive terminal required.",flush=True);return
    from staff_system.domain import DomainError
    try:
        with training.role_review() as review:
            roster=review.roster()
            if not roster:
                print("No eligible active invited TEST accounts. Expired roles cannot be extended here.",flush=True);return
            print("Selected synthetic Staff accounts only. No admin or custom grants.",flush=True)
            for index,row in enumerate(roster,1):
                print(f"{index}  {row['handle']} — {row['role']}",flush=True)
            selected=input("Choose an account number, or 0 to cancel: ").strip()
            if selected=="0":return
            if not selected.isascii() or not selected.isdigit() or not 1<=int(selected)<=len(roster):return
            row=roster[int(selected)-1]
            for index,role in enumerate(row["options"],1):print(f"{index}  {role}",flush=True)
            chosen=input("Choose an ordinary role, or 0 to cancel: ").strip()
            if not chosen.isascii() or not chosen.isdigit() or not 1<=int(chosen)<=len(row["options"]):return
            preview=review.preview(row["handle"],row["options"][int(chosen)-1])
            print(f"Review: {preview.handle}: {preview.before} -> {preview.after}",flush=True)
            end=datetime.fromtimestamp(preview.grant_expires_at,tz=timezone.utc).isoformat()
            print("Original role expiry remains:",end,flush=True)
            print("The exact owning role change revokes current scoped proofs. Fresh Staff password/MFA sign-in is required.",flush=True)
            if input("Type CHANGE ROLE to commit this synthetic role change: ")!="CHANGE ROLE":return
            if not gateway.active():
                print("Bench expired; no role change committed.",flush=True);return
            result=review.commit(preview,confirmed=True)
            print(f"Updated {result['handle']} to {result['role']}.",flush=True)
    except (DomainError,ValueError,OSError,RuntimeError):
        print("Role review unavailable or no longer exact. Verify selected training preparation, role state and expiry before retrying.",flush=True)
