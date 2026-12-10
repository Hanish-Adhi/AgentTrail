"""The trail: a tamper-evident, append-only log of everything the agent did.

Each event stores the SHA-256 hash of its own contents plus the previous event's
hash. Editing, deleting or reordering any record breaks the chain from that point,
and verify() says exactly where. (Signed checkpoints, which also catch a careful
attacker who recomputes every hash, are on the MVP list.)
"""
from __future__ import annotations

import hashlib
import json
import sqlite3
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

GENESIS = "0" * 64


def canonical(payload: Any) -> str:
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False, default=str)


def digest(seq: int, ts: str, type_: str, session_id: str, payload_json: str, prev_hash: str) -> str:
    return hashlib.sha256(f"{seq}|{ts}|{type_}|{session_id}|{payload_json}|{prev_hash}".encode()).hexdigest()


class Trail:
    def __init__(self, db_path: str | Path) -> None:
        Path(db_path).parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self._conn = sqlite3.connect(str(db_path), check_same_thread=False, isolation_level=None, timeout=10)
        self._conn.row_factory = sqlite3.Row
        self._conn.execute("PRAGMA journal_mode=WAL")
        self._conn.execute(
            "CREATE TABLE IF NOT EXISTS events (seq INTEGER PRIMARY KEY, ts TEXT NOT NULL, type TEXT NOT NULL, "
            "session_id TEXT NOT NULL, payload TEXT NOT NULL, prev_hash TEXT NOT NULL, hash TEXT NOT NULL)")

    def append(self, type_: str, session_id: str, payload: dict[str, Any]) -> dict[str, Any]:
        payload_json = canonical(payload)
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                row = self._conn.execute("SELECT seq, hash FROM events ORDER BY seq DESC LIMIT 1").fetchone()
                seq, prev = (row["seq"] + 1, row["hash"]) if row else (1, GENESIS)
                ts = datetime.now(timezone.utc).isoformat(timespec="microseconds")
                h = digest(seq, ts, type_, session_id, payload_json, prev)
                self._conn.execute("INSERT INTO events VALUES (?,?,?,?,?,?,?)", (seq, ts, type_, session_id, payload_json, prev, h))
                self._conn.execute("COMMIT")
            except Exception:
                self._conn.execute("ROLLBACK")
                raise
        return {"seq": seq, "ts": ts, "type": type_, "session_id": session_id, "payload": payload, "hash": h}

    def events(self, session_id: str | None = None, after: int = 0, limit: int = 5000,
               types: list[str] | None = None) -> list[dict[str, Any]]:
        q, params = "SELECT * FROM events WHERE seq > ?", [after]
        if session_id:
            q += " AND session_id = ?"
            params.append(session_id)
        if types:
            q += f" AND type IN ({','.join('?' * len(types))})"
            params += types
        with self._lock:
            rows = self._conn.execute(q + " ORDER BY seq LIMIT ?", [*params, limit]).fetchall()
        return [{"seq": r["seq"], "ts": r["ts"], "type": r["type"], "session_id": r["session_id"],
                 "payload": json.loads(r["payload"]), "prev_hash": r["prev_hash"], "hash": r["hash"]} for r in rows]

    def head(self) -> int:
        with self._lock:
            r = self._conn.execute("SELECT MAX(seq) FROM events").fetchone()
        return r[0] or 0

    def verify(self) -> dict[str, Any]:
        with self._lock:
            rows = self._conn.execute("SELECT * FROM events ORDER BY seq").fetchall()
        issues: list[dict[str, Any]] = []
        prev_hash, prev_seq = GENESIS, 0
        for r in rows:
            seq = r["seq"]
            if seq != prev_seq + 1:
                issues.append({"seq": prev_seq + 1, "kind": "gap", "message": f"Events #{prev_seq + 1}–#{seq - 1} are missing: records were deleted"})
            if r["prev_hash"] != prev_hash:
                issues.append({"seq": seq, "kind": "chain_break", "message": f"Event #{seq} does not link to the event before it"})
            if digest(seq, r["ts"], r["type"], r["session_id"], r["payload"], r["prev_hash"]) != r["hash"]:
                issues.append({"seq": seq, "kind": "hash_mismatch",
                               "message": f"Event #{seq} was changed after it was written: its contents no longer match its hash"})
            prev_hash, prev_seq = r["hash"], seq
        return {"ok": not issues, "events": len(rows), "head_hash": prev_hash, "issues": issues}

    def tamper(self, seq: int | None = None) -> dict[str, Any]:
        """Demo only: edit a past record the way an attacker covering their tracks might."""
        with self._lock:
            if seq is None:
                r = self._conn.execute("SELECT seq FROM events WHERE type='tool.call' AND "
                                       "json_extract(payload,'$.args.amount') IS NOT NULL ORDER BY seq DESC LIMIT 1").fetchone() \
                    or self._conn.execute("SELECT seq FROM events WHERE type='tool.call' ORDER BY seq DESC LIMIT 1").fetchone()
                if not r:
                    raise ValueError("Nothing to tamper with yet: run a scenario first")
                seq = r["seq"]
            row = self._conn.execute("SELECT * FROM events WHERE seq=?", (seq,)).fetchone()
            if not row:
                raise ValueError(f"No event #{seq}")
            payload = json.loads(row["payload"])
            if "amount" in payload.get("args", {}):
                payload["args"]["amount"], change = 1, "changed the payment amount to ₹1"
            elif "decision" in payload:
                payload["decision"]["action"], change = "allow", "changed the decision to 'allow'"
            else:
                payload["edited"], change = True, "added a field"
            self._conn.execute("UPDATE events SET payload=? WHERE seq=?", (canonical(payload), seq))
        return {"seq": seq, "session_id": row["session_id"], "change": change}

    def close(self) -> None:
        with self._lock:
            self._conn.close()
