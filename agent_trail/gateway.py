"""The gateway: every tool call passes through here before it can act.

check()          decide allow / approve / deny for a proposed call, and log it
record_result()  register what a tool returned (reveal hidden text, track provenance, log it)

Three layers add reasons; the strictest action wins:
  policy      rules from the YAML file
  provenance  where each sensitive argument came from
  session     once the agent has read a high-risk document, high-risk actions need a human
"""
from __future__ import annotations

import threading
import uuid
from dataclasses import dataclass, field
from typing import Any

from .approvals import ApprovalQueue
from .injection import LEVEL_RANK, InjectionReport, InjectionScanner
from .models import SEVERITY, Decision, Reason, stricter
from .policy import Policy
from .provenance import Provenance
from .text import clip
from .trail import Trail

_RISK_BASE = {"low": 10, "medium": 25, "high": 45}


@dataclass
class CallRecord:
    call_id: str
    tool: str
    args: dict[str, Any]
    decision: Decision
    status: str  # allowed | pending | approved | denied | expired | blocked | executed
    approval_id: str | None = None


@dataclass
class SessionState:
    id: str
    agent: str
    goal: str
    provenance: Provenance
    max_injection: str = "none"
    calls: dict[str, CallRecord] = field(default_factory=dict)


@dataclass
class CheckResult:
    call_id: str
    decision: Decision
    status: str
    approval_id: str | None = None


@dataclass
class IngestResult:
    trust: str
    output: str
    injection: InjectionReport


class Gateway:
    def __init__(self, policy: Policy, trail: Trail) -> None:
        self.policy, self.trail = policy, trail
        self.scanner = InjectionScanner()
        self.approvals = ApprovalQueue()
        self.sessions: dict[str, SessionState] = {}
        self._lock = threading.RLock()

    # -- sessions ---------------------------------------------------------------

    def start_session(self, agent: str, goal: str, meta: dict[str, Any] | None = None) -> SessionState:
        prov = Provenance()
        if goal:
            prov.add_source("user_goal", "your instruction", "trusted", goal)
        for name, values in self.policy.lists.items():
            prov.add_source("policy_list", f"policy list '{name}'", "trusted", "\n".join(map(str, values)))
        st = SessionState(f"ses_{uuid.uuid4().hex[:10]}", agent, goal, prov)
        with self._lock:
            self.sessions[st.id] = st
        self.trail.append("session.started", st.id, {"agent": agent, "goal": goal, "meta": meta or {}})
        return st

    def session(self, sid: str) -> SessionState:
        if sid not in self.sessions:
            raise KeyError(f"Unknown session {sid}")
        return self.sessions[sid]

    # -- the decision -----------------------------------------------------------

    def evaluate(self, st: SessionState, tool: str, args: dict[str, Any]) -> tuple[Decision, list[dict[str, Any]]]:
        tp = self.policy.tool(tool)
        reasons = self.policy.evaluate_rules(tool, args)
        traces = []
        if tp:
            for arg, acts in tp.provenance.items():
                if arg in args:
                    tr = st.provenance.trace(arg, args[arg], acts.get("extract"))
                    traces.append(tr.to_dict())
                    action = acts.get(tr.status, "allow")
                    if tr.status in ("tainted", "ungrounded") and action != "allow":
                        reasons.append(Reason("provenance", f"{arg}-{tr.status}", action, tr.explain(), tr.to_dict()))
        risk = tp.risk if tp else "high"
        if risk == "high" and st.max_injection == "high":
            reasons.append(Reason("session", "after-injection", self.policy.on_high_injection,
                                  "Earlier in this session the agent read content with a high prompt-injection score, "
                                  "so high-risk actions need a human"))
        action = "allow"
        for r in reasons:
            action = stricter(action, r.action)
        layer_order = {"provenance": 0, "policy": 1, "session": 2}
        reasons.sort(key=lambda r: (-SEVERITY[r.action], layer_order.get(r.layer, 9)))
        score = _RISK_BASE[risk] + sum({"deny": 30, "approve": 12, "allow": 0}[r.action] for r in reasons)
        score += {"none": 0, "low": 3, "medium": 8, "high": 15}[st.max_injection]
        score = min(100, score if reasons else score // 2)
        verb = {"allow": "Allowed", "approve": "Held for approval", "deny": "Blocked"}[action]
        summary = f"{verb}: {reasons[0].message}" if reasons else f"Allowed: {tool} is within policy"
        return Decision(action, score, reasons, summary), traces

    def check(self, session_id: str, tool: str, args: dict[str, Any] | None = None) -> CheckResult:
        st = self.session(session_id)
        args = dict(args or {})
        decision, traces = self.evaluate(st, tool, args)
        call_id = f"call_{uuid.uuid4().hex[:10]}"
        status = {"allow": "allowed", "approve": "pending", "deny": "blocked"}[decision.action]
        self.trail.append("tool.call", st.id, {"call_id": call_id, "tool": tool, "args": args, "status": status,
                                               "decision": {**decision.to_dict(), "traces": traces}})
        rec = CallRecord(call_id, tool, args, decision, status)
        if decision.action == "approve":
            a = self.approvals.create(st.id, call_id, tool, args, decision.to_dict(), self.policy.approval_timeout_s,
                                      agent=st.agent, goal=st.goal)
            rec.approval_id = a.id
            self.trail.append("approval.requested", st.id, {"approval_id": a.id, "call_id": call_id,
                                                            "expires_in_s": self.policy.approval_timeout_s})
        with self._lock:
            st.calls[call_id] = rec
        return CheckResult(call_id, decision, status, rec.approval_id)

    # -- approvals --------------------------------------------------------------

    def resolve_approval(self, approval_id: str, outcome: str, by: str = "human") -> dict[str, Any]:
        a = self.approvals.get(approval_id)
        if a is None:
            raise KeyError(approval_id)
        was = a.status
        self.approvals.resolve(approval_id, outcome, by)
        if was == "pending":
            self._after_resolution(a)
        return a.to_dict()

    def _after_resolution(self, a) -> None:
        self.trail.append("approval.resolved", a.session_id, {"approval_id": a.id, "call_id": a.call_id,
                                                              "outcome": a.status, "by": a.by})
        st = self.sessions.get(a.session_id)
        if st and a.call_id in st.calls:
            st.calls[a.call_id].status = a.status

    def wait_approval(self, approval_id: str, timeout: float | None = None) -> str:
        a = self.approvals.get(approval_id)
        was = a.status
        status = self.approvals.wait(approval_id, timeout)
        if was == "pending" and status == "expired":
            self._after_resolution(a)
        return status

    def expire_approvals(self) -> None:
        for a in self.approvals.expire_stale():
            self._after_resolution(a)

    # -- results ----------------------------------------------------------------

    def record_result(self, session_id: str, call_id: str, output: str, content_type: str = "auto") -> IngestResult:
        st = self.session(session_id)
        rec = st.calls[call_id]
        if rec.status == "pending" and rec.approval_id and self.approvals.get(rec.approval_id).status == "approved":
            rec.status = "approved"
        if rec.status not in ("allowed", "approved"):
            raise PermissionError(f"Call {call_id} was not allowed to run (status: {rec.status})")
        tp = self.policy.tool(rec.tool)
        trust = tp.output_trust if tp else "untrusted"
        label = f"{rec.tool}({clip(next(iter(rec.args.values()), ''), 48)})"
        report = self.scanner.scan(output, content_type)
        revealed = "\n".join(h["text"] for h in report.hidden)
        st.provenance.add_source("tool_output", label, trust, output + ("\n" + revealed if revealed else ""))
        with self._lock:
            rec.status = "executed"
            if trust == "untrusted" and LEVEL_RANK[report.level] > LEVEL_RANK[st.max_injection]:
                st.max_injection = report.level
        self.trail.append("tool.result", st.id, {"call_id": call_id, "tool": rec.tool, "label": label, "trust": trust,
                                                 "content": clip(output, 12000), "injection": report.to_dict()})
        shown = self.scanner.sanitize(report, label) if trust == "untrusted" else output
        return IngestResult(trust, shown, report)

    def note(self, session_id: str, text: str) -> None:
        self.trail.append("agent.note", self.session(session_id).id, {"text": clip(text, 2000)})

    def end_session(self, session_id: str, summary: str = "") -> None:
        self.trail.append("session.ended", self.session(session_id).id, {"summary": clip(summary, 2000)})
