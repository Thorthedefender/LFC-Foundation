"""Actual current gateway Windows HR flow with separate Android denial."""

def verify_hr(console, call, route, scope, windows, android, new_id):
    def roster():
        return console("windows-staff", windows, "hr-roster", {})

    def send(command, body, *, client="windows-staff", token=windows):
        prefix = "/staff" if client == "windows-staff" else "/android-staff"
        return call("POST", route(client, client, prefix + scope + "/console/" + command), body, token)

    initial = roster()
    member = next(row for row in initial["personnel"] if row["display_name"] == "Synthetic volunteer Rowan")
    review = initial["pending"][0]
    assert review["member"] == member["display_name"] and review["can_approve"]
    assert send("hr-roster", {}, client="android-staff", token=android)[0] == 403
    assert send("hr-roster", {}, token=android)[0] == 403
    change = {"membership_id": member["membership_id"], "revision": member["revision"], "display_name": "Synthetic volunteer Rowan reviewed"}
    assert send("hr-personnel-label", change) == (200, {"state": "updated"})
    assert send("hr-personnel-label", change)[0] == 409
    body = {"request_id": review["request_id"], "review": review["review"], "approve": True}
    assert send("hr-shift-review", body)[0] == 409
    updated = roster()["pending"][0]
    assert updated["member"] == change["display_name"] and updated["review"] != review["review"]
    body["review"] = updated["review"]
    assert send("hr-shift-review", body) == (200, {"state": "approved"})
    assert send("hr-shift-review", body)[0] == 403
    assert roster()["pending"] == []
    assert send("hr-personnel-label", {**change, "membership_id": new_id()})[0] == 403
    print("Actual one-origin Windows HR label revision, stale review, exact volunteer approval, unknown member and Android denial passed.")
