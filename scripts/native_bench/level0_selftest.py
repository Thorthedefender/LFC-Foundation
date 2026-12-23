"""Same-event key-bound Master device administration and independent promotion controls."""
from lfc_foundation.values import encode_canonical,new_id

def verify_level0(owner,invoke,sessions):
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import ec
    code,roster=invoke("windows","device-admin-list",{"session":sessions["windows"]})
    assert code==200 and len(roster["candidates"])==1 and not roster["reconciliation_required"]
    added=roster["candidates"][0]
    target=added["device_id"]
    def action(command,body):
        status,p=invoke("windows",command+"-preview",{"session":sessions["windows"],"operation_id":new_id(),**body})
        assert status==200 and p["state"]=="previewed"
        exact={"session":sessions["windows"],"operation_id":p["operation_id"],"digest":p["digest"]}
        assert invoke("windows",command+"-execute",exact)[0]==403
        assert invoke("android",command+"-approve",{**exact,"session":sessions["android"]})[0]==403
        assert invoke("windows",command+"-approve",exact)[0]==200
        code,result=invoke("windows",command+"-execute",exact)
        assert code==200 and result["state"]=="completed"
        return result
    action("device-admin",{"target_id":target,"action":"add"})
    assert owner.bound.allows_peer(added["ipv6"])
    new_key=owner.fixture_level0_key
    token=owner.proof(added["client"])
    p=f"/owner/v1/{added['client']}/orgs/{owner.metadata['org_id']}/events/{owner.metadata['event_id']}/devices/{target}/enroll"
    raw=encode_canonical({})
    challenge=owner.bound.challenge(added["ipv6"],token,p,raw)
    signature=new_key.sign(challenge.message,ec.ECDSA(hashes.SHA256()))
    assert owner.bound.invoke(added["ipv6"],token,p,raw,challenge.challenge_id,signature)[0]==200
    action("device-admin",{"target_id":target,"action":"remove"})
    assert not owner.bound.allows_peer(added["ipv6"])
    code,row=invoke("android","promotion-list",{"session":sessions["android"]})
    assert code==200 and row["simulation_only"] is True and not row["production_install_allowed"]
    assert invoke("windows","promotion-preview",{"session":sessions["windows"],"operation_id":new_id(),"target":"website","direction":"promote"})[0]==403
    for target in ("main-server","website","staff-windows","ordinary-android"):
        result=action("promotion",{"target":target,"direction":"promote"})
        assert result["after"]["simulation_only"] is True and result["after"]["production_install_allowed"] is False
    current={r["target"]:r for r in invoke("windows","promotion-list",{"session":sessions["windows"]})[1]["targets"]}
    assert all(r["compatible"] for r in current.values())
    initial={r["target"]:r for r in row["targets"]}
    if "rollback" in current["main-server"]:
        assert all(r["rollback"]==initial[target]["installed"] and r["rollback"]!=r["installed"] for target,r in current.items())
        restored=action("promotion",{"target":"main-server","direction":"rollback"})
        assert restored["plan"]["selected"]==current["main-server"]["rollback"]
        after={r["target"]:r for r in invoke("windows","promotion-list",{"session":sessions["windows"]})[1]["targets"]}
        assert after["main-server"]["installed"]==current["main-server"]["rollback"]
        assert all(after[t]["installed"]==current[t]["installed"] for t in ("website","staff-windows","ordinary-android"))
    print("Actual same-event key-bound Master device add/revoke and four separate manual promotion simulations, cross-client/unapproved denial passed.")
