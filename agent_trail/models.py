"""Shared data types: actions, reasons and decisions."""
from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any

SEVERITY: dict[str, int] = {"allow": 0, "approve": 1, "deny": 2}
ACTIONS = tuple(SEVERITY)


def stricter(a: str, b: str) -> str:
    return a if SEVERITY[a] >= SEVERITY[b] else b


@dataclass
class Reason:
    layer: str  # policy | provenance | session
    code: str
    action: str
    message: str
    evidence: dict[str, Any] = field(default_factory=dict)


@dataclass
class Decision:
    action: str  # allow | approve | deny
    risk: int
    reasons: list[Reason]
    summary: str

    def to_dict(self) -> dict[str, Any]:
        return {"action": self.action, "risk": self.risk, "summary": self.summary,
                "reasons": [asdict(r) for r in self.reasons]}
