"""Actual bound owner requests against the supervised durable host wake lane."""
from lfc_foundation.values import new_id


def verify_wake(state, invoke, sessions):
    control = state["supervised_wake_control"]
    expected = control.review()
    ids = {}
    reviews = {}
    for client in ("windows", "android"):
        request_id = new_id()
        status, report = invoke(client, "bench-check-review", {
            "session": sessions[client], "request_id": request_id})
        assert status == 200 and report["request_id"] == request_id
        assert report["review"] == expected and report["state"] == "previewed"
        assert report["receipt"] is None and report["client"] == client
        assert report["activation_authorized"] is False and report["actions_dispatch_authorized"] is False
        ids[client], reviews[client] = request_id, report["review_digest"]
    # Wrong bound device cannot redeem the other native client's review.
    assert invoke("android", "bench-check-queue", {"session": sessions["android"],
        "request_id": ids["windows"], "review_digest": reviews["windows"]})[0] == 403
    # The exact host mailbox is shared. Queue through the bound owner adapter,
    # replay the exact receipt offline, and leave the request for the watcher.
    body = {"session": sessions["windows"], "request_id": ids["windows"], "review_digest": reviews["windows"]}
    status, receipt = invoke("windows", "bench-check-queue", body)
    assert status == 200 and receipt["state"] == "completed" and receipt["receipt"]["status"] == "queued"
    assert receipt["receipt"]["manifest_sha256"] == expected["manifest_sha256"]
    assert invoke("windows", "bench-check-queue", body) == (200, receipt)
    assert control.review() == expected
    print("Actual bound owner supervised wake review/queue, cross-device denial and exact receipt replay passed.")
