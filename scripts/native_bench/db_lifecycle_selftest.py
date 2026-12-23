"""Exercise an explicitly registered disposable DB through the bound owner API."""

def verify_database(invoke, sessions, target, new_id):
    def status():
        code, report = invoke("windows", "db-status", {"session": sessions["windows"], "target_id": target})
        assert code == 200 and report["fixture"] is True
        return report

    def perform(kind, snapshot_id=None):
        op = new_id()
        code, preview = invoke("windows", "db-preview", {"session": sessions["windows"],
            "operation_id": op, "target_id": target, "kind": kind, "snapshot_id": snapshot_id})
        assert code == 200 and preview["plan"]["kind"] == kind
        exact = {"session": sessions["windows"], "operation_id": op, "digest": preview["digest"]}
        assert invoke("windows", "db-execute", exact)[0] == 403
        assert invoke("android", "db-approve", {**exact, "session": sessions["android"]})[0] == 403
        assert invoke("windows", "db-approve", exact)[0] == 200
        code, result = invoke("windows", "db-execute", exact)
        assert code == 200 and result["state"] == "completed" and result["after"]["promotion"] is False
        assert invoke("windows", "db-execute", exact) == (200, result)
        return result["after"]

    baseline = status()["source"]
    assert baseline["schema_version"] == 1
    first = perform("backup")["backup"]["snapshot_id"]
    assert perform("migrate", first)["source"]["schema_version"] == 2
    assert perform("update")["source"]["content_sha256"] != baseline["content_sha256"]
    fresh = perform("backup")["backup"]["snapshot_id"]
    assert perform("reset", fresh)["source"] == baseline
    fresh = perform("backup")["backup"]["snapshot_id"]
    assert perform("delete", fresh)["source"]["integrity"] == "absent"
    assert status()["size_bytes"] == 0 and status()["source"]["integrity"] == "absent"
    assert perform("restore", fresh)["restored"] == baseline
    assert status()["size_bytes"] == 0
    assert perform("create")["source"] == baseline
    assert status()["source"] == baseline
    print("Actual bound Master API registered test DB backup/migrate/update/reset/delete/isolated restore/create, cross-client approval denial and exact replay passed.")
