import threading

from agent_trail.approvals import ApprovalQueue


def _fill(trail, n=8):
    for i in range(n):
        trail.append("tool.call", "s1", {"call_id": f"c{i}", "tool": "pay_upi", "args": {"payee": "p", "amount": 10 * i}})


def test_clean_chain_verifies(trail):
    _fill(trail)
    v = trail.verify()
    assert v["ok"] and v["events"] == 8


def test_edit_is_detected(trail):
    _fill(trail)
    t = trail.tamper(seq=4)
    v = trail.verify()
    assert not v["ok"] and v["issues"][0]["seq"] == 4 and v["issues"][0]["kind"] == "hash_mismatch" and "₹1" in t["change"]


def test_deletion_is_detected(trail):
    _fill(trail)
    trail._conn.execute("DELETE FROM events WHERE seq = 5")
    assert {"gap", "chain_break"} <= {i["kind"] for i in trail.verify()["issues"]}


def test_approval_flow():
    q = ApprovalQueue()
    a = q.create("s", "c", "pay_upi", {}, {}, timeout_s=5)
    threading.Timer(0.1, lambda: q.resolve(a.id, "approved", "tester")).start()
    assert q.wait(a.id) == "approved"


def test_approval_expires_closed():
    q = ApprovalQueue()
    assert q.wait(q.create("s", "c", "pay_upi", {}, {}, timeout_s=0.2).id) == "expired"
