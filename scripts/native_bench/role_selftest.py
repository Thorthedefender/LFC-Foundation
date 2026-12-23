"""Single-origin Windows role review and request, no self approval."""
def verify_role(console,call,route,scope,windows,android):
    def send(command,body,client="windows-staff",token=windows):
        prefix="/staff" if client=="windows-staff" else "/android-staff"
        return call("POST",route(client,client,prefix+scope+"/console/"+command),body,token)
    roster=console("windows-staff",windows,"hr-role-roster",{})
    member=next(row for row in roster["personnel"] if row["display_name"]=="Synthetic role review member")
    body={"membership_id":member["membership_id"],"role":"registration-desk"}
    preview=console("windows-staff",windows,"hr-role-preview",body)
    assert preview["before"]=="volunteer" and preview["after"]=="registration-desk"
    assert send("hr-role-request",{**body,"review":"0"*64})[0]==409
    assert send("hr-role-roster",{},"android-staff",android)[0]==403
    code,req=send("hr-role-request",{**body,"review":preview["review"]})
    assert code==200 and req["state"]=="pending"
    assert send("hr-role-review",{"request_id":req["request_id"]})[0]==403
    assert send("hr-role-approve",{"request_id":req["request_id"],"review":preview["review"]})[0]==409
    assert send("hr-role-commit",{"request_id":req["request_id"],"review":preview["review"]})[0]==409
    print("Actual one-origin Windows role preview/request, stale proof and self-approval denial; independent dual review tested at Staff owning TLS.")
