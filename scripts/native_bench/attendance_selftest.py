"""Actual exact one-origin Windows attendance; owning authorization unchanged."""

def verify_attendance(console,call,route,scope,windows,android,new_id):
    shifts=console("windows-staff",windows,"shifts",{})["items"]
    shift=next(s for s in shifts if s["name"]=="Test registration desk")["id"]
    def roster():return console("windows-staff",windows,"hr-attendance-roster",{"shift_id":shift})
    def send(command,body,client="windows-staff",token=windows):
        prefix="/staff" if client=="windows-staff" else "/android-staff"
        return call("POST",route(client,client,prefix+scope+"/console/"+command),body,token)
    initial=roster()
    member=next(r for r in initial["personnel"] if "Synthetic volunteer Rowan" in r["display_name"])
    assert member["state"]=="scheduled" and member["eligible"]==["no-show"]
    assert send("hr-attendance-roster",{"shift_id":shift},"android-staff",android)[0]==403
    exact={"shift_id":shift,"membership_id":member["membership_id"],"review":member["review"],"target":"no-show"}
    assert send("hr-attendance-transition",{**exact,"review":"0"*64})[0]==409
    assert send("hr-attendance-transition",exact,"android-staff",android)[0]==403
    assert send("hr-attendance-transition",exact)==(200,{"state":"no-show"})
    assert send("hr-attendance-transition",exact)[0]==409
    current=next(r for r in roster()["personnel"] if r["membership_id"]==member["membership_id"])
    assert current["state"]=="no-show" and current["revision"]==1 and current["eligible"]==[]
    assert send("hr-attendance-roster",{"shift_id":new_id()})[0]==403
    print("Exact one-origin Windows attendance selected after reviewed assignment; stale, Android, duplicate and unknown shift denied.")
