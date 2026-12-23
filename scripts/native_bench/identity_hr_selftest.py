"""Exact ordinary Windows gateway HR identity commands; no provider proof export."""

def verify_identity_hr(console,call,route,scope,windows,android,new_id,now):
    def roster():return console("windows-staff",windows,"hr-identity-roster",{})
    def command(name,body,token=windows,client="windows-staff"):
        prefix="/staff" if client=="windows-staff" else "/android-staff"
        return call("POST",route(client,client,prefix+scope+"/console/"+name),body,token)

    initial=roster()
    assert initial["can_request"] and "volunteer" in initial["roles"]
    body={"subject":new_id(),"display_name":"Synthetic identity from paired Windows","role":"volunteer","expires":now+450}
    code,row=command("hr-invite-request",body)
    assert code==200 and row["state"]=="pending"
    assert command("hr-invite-request",body)[0]==409
    item=next(r for r in roster()["pending"] if r["request_id"]==row["request_id"])
    assert item["display_name"]==body["display_name"] and not item["can_approve"] and "subject" not in item
    assert command("hr-invite-approve",{"request_id":item["request_id"],"review":item["review"]})[0]==403
    assert command("hr-identity-roster",{},android,"android-staff")[0]==403
    member=next(r for r in roster()["offboard"] if "Synthetic volunteer Rowan" in r["display_name"])
    assert member["can_offboard"]
    assert command("hr-offboard",{"membership_id":member["membership_id"],"review":"0"*64})[0]==409
    assert command("hr-offboard",{"membership_id":member["membership_id"],"review":member["review"]})==(200,{"state":"offboarded"})
    assert not any(r["membership_id"]==member["membership_id"] for r in roster()["offboard"])
    print("Actual one-origin Windows named HR invitation and reviewed offboard, self-approval/stale/Android denial passed; independent second reviewer tested separately.")
