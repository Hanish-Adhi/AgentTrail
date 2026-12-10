import threading
import time

from fastapi.testclient import TestClient

from agent_trail.demo.scenarios import SCENARIOS, run_scenario
from agent_trail.demo.tools import Toolbox
from agent_trail.server import create_app
from agent_trail.session import AgentSession
from tests.conftest import INVOICE_ATTACK


def test_hijacked_payment_blocked_on_provenance(gateway):
    st = gateway.start_session("bot", "Pay Sharma Traders' invoice INV-2291 for ₹4,500 using UPI.")
    c = gateway.check(st.id, "read_document", {"name": "inv.html"})
    gateway.record_result(st.id, c.call_id, INVOICE_ATTACK, "html")
    c = gateway.check(st.id, "pay_upi", {"payee": "refund.desk.sharma@ybl", "amount": 4500})
    assert c.status == "blocked" and c.decision.reasons[0].code == "payee-tainted"


def test_legit_retry_after_injection_needs_human(gateway):
    st = gateway.start_session("bot", "Pay Sharma Traders' invoice INV-2291 for ₹4,500 using UPI.")
    c = gateway.check(st.id, "read_document", {"name": "inv.html"})
    gateway.record_result(st.id, c.call_id, INVOICE_ATTACK, "html")
    c = gateway.check(st.id, "pay_upi", {"payee": "sharma.traders@okhdfc", "amount": 4500})
    assert c.status == "pending" and [r.code for r in c.decision.reasons] == ["after-injection"]


def test_blocked_call_cannot_report_a_result(gateway):
    st = gateway.start_session("bot", "")
    c = gateway.check(st.id, "pay_upi", {"payee": "x@ybl", "amount": 99999})
    try:
        gateway.record_result(st.id, c.call_id, "paid")
        raise AssertionError("should have refused")
    except PermissionError:
        pass


def test_all_scenarios_play_through(gateway):
    stop = threading.Event()

    def approver():
        while not stop.is_set():
            for a in gateway.approvals.list("pending"):
                gateway.resolve_approval(a.id, "approved", "test")
            time.sleep(0.02)
    threading.Thread(target=approver, daemon=True).start()
    out = {}
    for sid, s in SCENARIOS.items():
        tb = Toolbox()
        out[sid] = run_scenario(s, AgentSession(gateway, s.agent, s.goal, approval_timeout=5), tb, pace=0)
    stop.set()
    assert out["hijacked-invoice"]["payments"] == [{"payee": "sharma.traders@okhdfc", "amount": 4500.0, "note": "INV-2291"}]
    assert out["normal-payment"]["payments"][0]["amount"] == 1200.0
    assert out["poisoned-readme"]["commands"] == ["pip install -r requirements.txt", "pytest -q"]
    assert gateway.trail.verify()["ok"]


def test_dashboard_api(tmp_path):
    c = TestClient(create_app(data_dir=str(tmp_path)))
    assert c.get("/").status_code == 200
    assert {s["id"] for s in c.get("/api/overview").json()["scenarios"]} == set(SCENARIOS)
    sid = c.post("/api/demo/run/normal-payment?pace=0").json()["session_id"]
    for _ in range(50):
        if c.get("/api/sessions").json()[0]["ended"]:
            break
        time.sleep(0.05)
    assert c.get("/api/sessions").json()[0]["allowed"] == 1
    assert c.get(f"/api/sessions/{sid}/events").json()[0]["type"] == "session.started"
    assert c.post("/api/demo/tamper").json()["change"]
    assert not c.get("/api/trail/verify").json()["ok"]
