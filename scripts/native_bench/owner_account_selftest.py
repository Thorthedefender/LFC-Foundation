"""Actual same-event aggregate and registered owner request proof, test-only."""
from base64 import b64encode
from http.client import HTTPSConnection
from urllib.parse import urlsplit
import ssl,json

def verify_owner(state):
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.hazmat.primitives import hashes
    from lfc_foundation.identity import IdentityError
    from lfc_foundation.values import encode_canonical,new_id
    from lfc_owner.identity.sessions import CLIENTS
    owner=state["owner_gateway"];ordinary=state["gateway"]
    assert owner.fixture_keys is not None and owner.metadata["org_id"]==state["org"] and owner.metadata["event_id"]==state["event"]
    devices={next(c for c,a in CLIENTS.items() if a==row.audience):row for row in owner.inventory}
    proofs={c:owner.proof(c) for c in devices}
    def route(c,command):return f"/owner/v1/{c}/orgs/{state['org']}/events/{state['event']}/devices/{devices[c].device_id}/{command}"
    def invoke(c,command,data=None,wrong_key=None,wrong_peer=None):
        path=route(c,command);raw=encode_canonical(data or {});peer=devices[c].ipv6
        challenge=owner.bound.challenge(peer,proofs[c],path,raw)
        signature=owner.fixture_keys[wrong_key or c].sign(challenge.message,ec.ECDSA(hashes.SHA256()))
        return owner.bound.invoke(wrong_peer or peer,proofs[c],path,raw,challenge.challenge_id,signature)
    assert invoke("windows","enroll",wrong_key="android")[0]==403
    assert invoke("windows","enroll",wrong_peer=devices["android"].ipv6)[0]==403
    for client in devices:assert invoke(client,"enroll")== (200,{"state":"enrolled"})
    sessions={c:invoke(c,"session-open")[1]["session"] for c in devices}
    for c in devices:
        status,report=invoke(c,"summary-status",{"session":sessions[c]})
        assert status==200 and report["status"]=="ready" and report["reference_aligned"] is True
        staff=report["providers"]["LFC-Staff-System"]["data"];reg=report["providers"]["LFC-Reg-System"]["data"]
        expected=state.get("reviewed_provider_versions",{})
        assert staff["provider_version"]==expected.get("staff",("0.1.0-dev.33" if state.get("pairing_cohort") else "0.1.0-dev.32" if state.get("role_cohort") else "0.1.0-dev.31" if state.get("department_cohort") else "0.1.0-dev.29" if state.get("wake_cohort") else "0.1.0-dev.28" if state.get("attendance") else "0.1.0-dev.26" if state.get("hr_identity") else "0.1.0-dev.25" if state["round2_hr"] else "0.1.0-dev.23")) and staff["active_staff"]>=2
        assert reg["provider_version"]==expected.get("reg",("0.1.0-dev.28" if state.get("pairing_cohort") else "0.1.0-dev.27" if state.get("role_cohort") else "0.1.0-dev.26" if state.get("department_cohort") else "0.1.0-dev.25" if state.get("wake_cohort") else "0.1.0-dev.24" if state.get("attendance") else "0.1.0-dev.23" if state.get("hr_identity") else "0.1.0-dev.22" if state["round2_hr"] else "0.1.0-dev.21")) and (reg["confirmed_orders"],reg["badge_count"],reg["checked_in"])==(1,2,2)
        assert reg["finance"]["captured_minor"]==2000 and reg["synthetic_only"] is True
        assert "Synthetic connected attendee" not in json.dumps(report)
    assert invoke("android","summary-status",{"session":sessions["windows"]})[0]==403
    reader=state.get("supervised_update_reader")
    if reader is not None:
        expected=reader.report()
        assert expected["status"]=="available" and expected["current"] is not None
        for c in devices:
            code,envelope=invoke(c,"update-status",{"session":sessions[c]})
            assert code==200 and envelope["update"]==expected
            assert envelope["org_id"]==state["org"] and envelope["event_id"]==state["event"]
            assert envelope["update"]["live_health_verified"] is False
            assert str(reader.root) not in json.dumps(envelope) and reader.public_key.hex() not in json.dumps(envelope)
        assert invoke("android","update-status",{"session":sessions["windows"]})[0]==403
        with reader.locked() as locked:
            assert locked
            code,envelope=invoke("windows","update-status",{"session":sessions["windows"]})
            assert code==200 and envelope["update"]["status"]=="busy"
            assert envelope["update"]["current"] is None
        assert reader.report()==expected
        print("Both exact bound owner clients read current committed supervised journal; busy, wrong session and redaction verified.")
    elif state.get("hr_identity"):
        assert invoke("windows","update-status",{"session":sessions["windows"]})[0]==503
    if state.get("wake_cohort"):
        from lfc_foundation.values import new_id
        control=state.get("supervised_wake_control")
        if control is None:
            assert invoke("windows","bench-check-review",{"session":sessions["windows"],"request_id":new_id()})[0]==503
        else:
            from .wake_selftest import verify_wake
            verify_wake(state,invoke,sessions)
    # Actual ordinary gateway-issued staff bearer cannot authorize owner challenges.
    endpoint=urlsplit(ordinary.origin)
    con=HTTPSConnection(endpoint.hostname,endpoint.port,context=ssl.create_default_context(cafile=str(ordinary.certificate.with_suffix(".pem"))),timeout=4)
    try:
        con.request("POST","/connection/v1/windows-staff/exchange",body=json.dumps({"code":ordinary.code("windows-staff")}),headers={"Content-Type":"application/json"})
        response=con.getresponse();assert response.status==200;ordinary_token=json.loads(response.read())["access_token"]
    finally:con.close()
    try:owner.bound.challenge(devices["windows"].ipv6,ordinary_token,route("windows","summary-status"),encode_canonical({"session":sessions["windows"]}))
    except IdentityError:pass
    else:raise AssertionError("Ordinary account authorized owner proof")
    con=HTTPSConnection(endpoint.hostname,endpoint.port,context=ssl.create_default_context(cafile=str(ordinary.certificate.with_suffix(".pem"))),timeout=4)
    try:
        con.request("POST","/connection/v1/windows-staff/logout",body="{}",headers={"Authorization":"Bearer "+ordinary_token,"Content-Type":"application/json"})
        assert con.getresponse().status==200
    finally:con.close()
    # The bound listener uses actual IPv6 TLS. Loopback is not an approved ULA device.
    endpoint=urlsplit(owner.origin);path=route("windows","summary-status");raw=encode_canonical({"session":sessions["windows"]})
    body=encode_canonical({"path":path,"body_b64":b64encode(raw).decode("ascii")})
    context=ssl.create_default_context(cafile=str(owner.cert_path));context.minimum_version=ssl.TLSVersion.TLSv1_3
    for spoof in (False,True):
        con=HTTPSConnection(endpoint.hostname,endpoint.port,context=context,timeout=4)
        headers={"Authorization":"Bearer "+proofs["windows"],"Content-Type":"application/json"}
        if spoof:headers["X-Forwarded-For"]=devices["windows"].ipv6
        try:con.request("POST","/owner-device/v1/challenge",body,headers);response=con.getresponse();assert response.status==403;response.read()
        finally:con.close()
    status,inventory=invoke("windows","targets-list",{"session":sessions["windows"]});assert status==200
    target=next(row["target_id"] for row in inventory["targets"] if row["kind"]=="server")
    operation=new_id()
    status,preview=invoke("windows","server-preview",{"session":sessions["windows"],"operation_id":operation,"target_id":target,"action":"restart"})
    assert status==200
    exact={"session":sessions["windows"],"operation_id":operation,"digest":preview["digest"]}
    assert invoke("windows","server-execute",exact)[0]==403
    assert invoke("windows","server-approve",exact)[0]==200
    assert invoke("windows","server-execute",exact)[0]==200
    if state["round2_hr"]:
        from .db_lifecycle_selftest import verify_database
        database=next(row["target_id"] for row in inventory["targets"] if row["kind"]=="database")
        verify_database(invoke,sessions,database,new_id)
        code,report=invoke("windows","summary-status",{"session":sessions["windows"]})
        assert code==200 and report["status"]=="ready" and report["reference_aligned"] is True
        reg=report["providers"]["LFC-Reg-System"]["data"]
        assert (reg["confirmed_orders"],reg["badge_count"],reg["checked_in"])==(1,2,2)
    if owner.fixture_level0_key is not None:
        from .level0_selftest import verify_level0
        verify_level0(owner,invoke,sessions)
    for c in devices:assert invoke(c,"revoke",{"session":sessions[c]})==(200,{"state":"revoked"})
    print("Actual same-event Master summary: current owning counts/finance and privacy, ordinary account isolation, registered-key simulated ULA proof, actual IPv6 TLS spoof denial and isolated synthetic worker approval/execution/revocation passed.")
