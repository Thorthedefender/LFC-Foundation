"""Actual exact one-origin Windows department affiliation; no privilege change."""


def verify_department(console, call, route, scope, windows, android, new_id):
    def send(command, body, client="windows-staff", token=windows):
        prefix = "/staff" if client == "windows-staff" else "/android-staff"
        return call("POST", route(client, client, prefix + scope + "/console/" + command), body, token)

    def roster():
        return console("windows-staff", windows, "hr-department-roster", {})

    initial = roster()
    assert initial["limited"] is False and initial["departments"]
    member = next(r for r in initial["personnel"] if r["can_change"] and r["department"] is None)
    assert member["display_name"] and member["role"]
    target = initial["departments"][0]
    mid, did = member["membership_id"], target["id"]
    assert send("hr-department-roster", {}, "android-staff", android)[0] == 403
    body = {"membership_id": mid, "department_id": did}
    assert send("hr-department-preview", {**body, "department_id": new_id()})[0] == 403
    review = console("windows-staff", windows, "hr-department-preview", body)
    assert review["membership_id"] == mid and review["before"] is None and review["after"] == target
    exact = {**body, "review": review["review"]}
    assert send("hr-department-confirm", {**exact, "review": "0" * 64})[0] == 409
    assert send("hr-department-preview", body, "android-staff", android)[0] == 403
    assert send("hr-department-confirm", exact, "android-staff", android)[0] == 403
    assert send("hr-department-confirm", exact) == (200, {"state": "updated"})
    assert send("hr-department-confirm", exact)[0] == 409
    updated = next(r for r in roster()["personnel"] if r["membership_id"] == mid)
    assert updated["department"] == target and updated["revision"] == member["revision"] + 1
    assert updated["role"] == member["role"]
    clear = {"membership_id": mid, "department_id": None}
    preview = console("windows-staff", windows, "hr-department-preview", clear)
    assert preview["before"] == target and preview["after"] is None
    assert send("hr-department-confirm", {**clear, "review": preview["review"]}) == (200, {"state": "updated"})
    current = next(r for r in roster()["personnel"] if r["membership_id"] == mid)
    assert current["department"] is None and current["revision"] == member["revision"] + 2
    assert current["role"] == member["role"]
    print("Exact one-origin Windows department affiliation review/confirm, clear, stale and ordinary Android denial passed.")
