"""Dashboard server for the prototype.

    python -m agent_trail serve        # then open http://127.0.0.1:8700
"""
from __future__ import annotations

import asyncio
import json
import threading
import time
from collections import Counter
from pathlib import Path
from typing import Any, Literal

import anyio
from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import FileResponse, JSONResponse, StreamingResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel

from . import __version__
from .demo.scenarios import SCENARIOS, run_scenario
from .gateway import Gateway
from .policy import Policy
from .session import AgentSession
from .trail import Trail

DASHBOARD = Path(__file__).parent / "dashboard"


class ResolveIn(BaseModel):
    outcome: Literal["approved", "denied"]


class State:
    def __init__(self, policy_path: str | None, data_dir: str) -> None:
        self.policy_path, self.data_dir = policy_path, Path(data_dir)
        self.lock = threading.RLock()
        self._build()

    def _build(self) -> None:
        self.policy = Policy.load(self.policy_path)
        self.trail = Trail(self.data_dir / "trail.db")
        self.gateway = Gateway(self.policy, self.trail)

    def reset(self) -> None:
        with self.lock:
            self.trail.close()
            for name in ("trail.db", "trail.db-wal", "trail.db-shm"):
                (self.data_dir / name).unlink(missing_ok=True)
            self._build()


def create_app(policy_path: str | None = None, data_dir: str = ".agent_trail") -> FastAPI:
    app = FastAPI(title="Agent Trail prototype", version=__version__)
    state = State(policy_path, data_dir)

    def gw() -> Gateway:
        return state.gateway

    @app.exception_handler(KeyError)
    async def _nf(_, exc):
        return JSONResponse({"detail": f"Not found: {exc}"}, status_code=404)

    @app.get("/api/overview")
    def overview():
        g = gw()
        g.expire_approvals()
        v = g.trail.verify()
        calls = g.trail.events(types=["tool.call"], limit=100000)
        by = Counter(e["payload"]["status"] for e in calls)
        return {
            "policy": state.policy.name,
            "trail": {"ok": v["ok"], "events": v["events"], "issues": v["issues"][:5]},
            "head": g.trail.head(),
            "stats": {"allowed": by.get("allowed", 0), "held": by.get("pending", 0), "blocked": by.get("blocked", 0)},
            "scenarios": [{"id": s.id, "title": s.title, "domain": s.domain, "blurb": s.blurb} for s in SCENARIOS.values()],
        }

    @app.get("/api/sessions")
    def sessions():
        out: dict[str, dict[str, Any]] = {}
        for e in gw().trail.events(types=["session.started", "tool.call", "approval.resolved", "session.ended"], limit=200000):
            sid, p = e["session_id"], e["payload"]
            if e["type"] == "session.started":
                out[sid] = {"id": sid, "agent": p.get("agent"), "goal": p.get("goal"), "title": p.get("meta", {}).get("title"),
                            "domain": p.get("meta", {}).get("domain"), "started": e["ts"], "ended": None,
                            "allowed": 0, "held": 0, "blocked": 0, "approved": 0, "denied": 0, "expired": 0, "last": e["seq"]}
            elif sid in out:
                s = out[sid]
                s["last"] = e["seq"]
                if e["type"] == "tool.call":
                    s[{"allowed": "allowed", "pending": "held", "blocked": "blocked"}[p["status"]]] += 1
                elif e["type"] == "approval.resolved":
                    s[p["outcome"]] += 1
                    s["held"] = max(0, s["held"] - 1)
                else:
                    s["ended"] = e["ts"]
        return sorted(out.values(), key=lambda s: s["last"], reverse=True)

    @app.get("/api/sessions/{sid}/events")
    def session_events(sid: str):
        return gw().trail.events(session_id=sid)

    @app.get("/api/approvals")
    def approvals():
        g = gw()
        g.expire_approvals()
        return [a.to_dict() for a in g.approvals.list("pending")]

    @app.post("/api/approvals/{aid}/resolve")
    def resolve(aid: str, body: ResolveIn):
        return gw().resolve_approval(aid, body.outcome, "dashboard")

    @app.get("/api/trail/verify")
    def verify():
        return gw().trail.verify()

    @app.get("/api/stream")
    async def stream(request: Request, after: int = 0):
        async def gen():
            last, beat = after, time.time()
            yield "retry: 2000\n\n"
            while not await request.is_disconnected():
                for e in await anyio.to_thread.run_sync(lambda: gw().trail.events(after=last, limit=200)):
                    last = e["seq"]
                    yield f"data: {json.dumps(e, ensure_ascii=False, default=str)}\n\n"
                if time.time() - beat > 15:
                    beat = time.time()
                    await anyio.to_thread.run_sync(gw().expire_approvals)
                    yield ": keep-alive\n\n"
                await asyncio.sleep(0.35)
        return StreamingResponse(gen(), media_type="text/event-stream", headers={"Cache-Control": "no-cache"})

    @app.post("/api/demo/run/{scenario_id}")
    def demo_run(scenario_id: str, pace: float = 1.0):
        sc = SCENARIOS.get(scenario_id)
        if not sc:
            raise HTTPException(404, f"No scenario {scenario_id}")
        session = AgentSession(gw(), sc.agent, sc.goal, {"title": sc.title, "domain": sc.domain})
        threading.Thread(target=run_scenario, args=(sc, session), kwargs={"pace": pace}, daemon=True).start()
        return {"session_id": session.id}

    @app.post("/api/demo/tamper")
    def demo_tamper():
        try:
            return gw().trail.tamper()
        except ValueError as e:
            raise HTTPException(400, str(e))

    @app.post("/api/demo/reset")
    def demo_reset():
        state.reset()
        return {"ok": True}

    app.mount("/static", StaticFiles(directory=DASHBOARD), name="static")

    @app.get("/")
    def index():
        return FileResponse(DASHBOARD / "index.html")

    return app
