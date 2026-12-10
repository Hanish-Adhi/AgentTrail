"""Policy-as-code: a YAML file that says what each tool may do.

Each tool can declare:
  risk          low | medium | high
  output_trust  trusted | untrusted   (how much to trust what the tool returns)
  provenance    per-argument actions when a value is tainted or ungrounded
  rules         conditions -> allow | approve | deny, with a human message

The engine knows nothing about payments or code: a domain is just a set of tools
in this file. See policies/default.yaml (finance and coding sections).
"""
from __future__ import annotations

import re
from collections import defaultdict
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

from .models import ACTIONS, Reason
from .text import as_number, inr, normalize

OPS = {"eq", "ne", "in", "not_in", "gt", "gte", "lt", "lte", "contains", "matches"}
DEFAULT_POLICY = Path(__file__).parent / "policies" / "default.yaml"


class PolicyError(ValueError):
    pass


@dataclass
class Rule:
    id: str
    action: str
    message: str
    when: list[dict[str, Any]] = field(default_factory=list)  # all must match; empty = always


@dataclass
class ToolPolicy:
    name: str
    domain: str = "general"
    risk: str = "medium"
    output_trust: str = "untrusted"
    provenance: dict[str, dict[str, str]] = field(default_factory=dict)
    rules: list[Rule] = field(default_factory=list)


class Policy:
    def __init__(self, data: dict[str, Any], text: str = "", path: str | None = None) -> None:
        self.text, self.path = text, path
        data = data or {}
        self.name: str = data.get("name", "Unnamed policy")
        d = data.get("defaults", {}) or {}
        self.unknown_tool: str = d.get("unknown_tool", "approve")
        self.approval_timeout_s: float = float(d.get("approval_timeout_s", 120))
        self.lists: dict[str, list[Any]] = {k: list(v or []) for k, v in (data.get("lists", {}) or {}).items()}
        s = data.get("session", {}) or {}
        self.on_high_injection: str = (s.get("on_high_injection") or {}).get("high_risk_tools", "approve")
        self.tools: dict[str, ToolPolicy] = {}
        for domain, tools in (data.get("domains", {}) or {}).items():
            for name, cfg in (tools or {}).items():
                self.tools[name] = self._tool(name, domain, cfg or {})
        self._validate()

    @classmethod
    def load(cls, path: str | Path | None = None) -> "Policy":
        p = Path(path) if path else DEFAULT_POLICY
        return cls.from_text(p.read_text(encoding="utf-8"), str(p))

    @classmethod
    def from_text(cls, text: str, path: str | None = None) -> "Policy":
        try:
            return cls(yaml.safe_load(text) or {}, text, path)
        except yaml.YAMLError as e:
            raise PolicyError(f"Policy is not valid YAML: {e}") from e

    def _tool(self, name: str, domain: str, cfg: dict[str, Any]) -> ToolPolicy:
        rules = []
        for i, r in enumerate(cfg.get("rules", []) or []):
            when = r.get("when") or []
            rules.append(Rule(str(r.get("id") or f"{name}-rule-{i + 1}"), r.get("action", "deny"),
                              r.get("message") or f"Rule {i + 1} matched", [when] if isinstance(when, dict) else list(when)))
        prov = {arg: {"tainted": (a or {}).get("tainted", "approve"), "ungrounded": (a or {}).get("ungrounded", "allow"),
                      "extract": (a or {}).get("extract")}
                for arg, a in (cfg.get("provenance", {}) or {}).items()}
        return ToolPolicy(name, domain, cfg.get("risk", "medium"), cfg.get("output_trust", "untrusted"), prov, rules)

    def _validate(self) -> None:
        for a in (self.unknown_tool, self.on_high_injection):
            if a not in ACTIONS:
                raise PolicyError(f"Unknown action '{a}' (use allow, approve or deny)")
        for t in self.tools.values():
            if t.risk not in ("low", "medium", "high"):
                raise PolicyError(f"{t.name}: risk must be low, medium or high")
            if t.output_trust not in ("trusted", "untrusted"):
                raise PolicyError(f"{t.name}: output_trust must be trusted or untrusted")
            for arg, acts in t.provenance.items():
                if acts["tainted"] not in ACTIONS or acts["ungrounded"] not in ACTIONS:
                    raise PolicyError(f"{t.name}.provenance.{arg}: unknown action")
                if acts["extract"] not in (None, "urls"):
                    raise PolicyError(f"{t.name}.provenance.{arg}: extract can only be 'urls'")
            for r in t.rules:
                if r.action not in ACTIONS:
                    raise PolicyError(f"{t.name}/{r.id}: unknown action '{r.action}'")
                for c in r.when:
                    if c.get("op") not in OPS or "arg" not in c:
                        raise PolicyError(f"{t.name}/{r.id}: each condition needs an 'arg' and an op from {sorted(OPS)}")
                    self.resolve(c.get("value"))

    def tool(self, name: str) -> ToolPolicy | None:
        return self.tools.get(name)

    def resolve(self, value: Any) -> Any:
        if isinstance(value, str) and value.startswith("$"):
            if value[1:] not in self.lists:
                raise PolicyError(f"Unknown list '{value}'")
            return self.lists[value[1:]]
        return value

    def evaluate_rules(self, tool: str, args: dict[str, Any]) -> list[Reason]:
        tp = self.tools.get(tool)
        if tp is None:
            return [Reason("policy", "unknown-tool", self.unknown_tool, f"'{tool}' is not covered by the policy")]
        out = []
        for rule in tp.rules:
            if all(self._cond(c, args) for c in rule.when):
                out.append(Reason("policy", rule.id, rule.action, _render(rule.message, args), {"rule": rule.id}))
        return out

    def _cond(self, c: dict[str, Any], args: dict[str, Any]) -> bool:
        op, value, target = c["op"], args.get(c["arg"]), self.resolve(c.get("value"))
        if value is None:
            return False
        if op in ("gt", "gte", "lt", "lte"):
            n = as_number(value)
            return n is not None and {"gt": n > float(target), "gte": n >= float(target),
                                      "lt": n < float(target), "lte": n <= float(target)}[op]
        if op in ("eq", "ne"):
            return (normalize(value) == normalize(target)) == (op == "eq")
        if op in ("in", "not_in"):
            return (normalize(value) in [normalize(x) for x in target or []]) == (op == "in")
        if op == "contains":
            needles = target if isinstance(target, list) else [target]
            return any(normalize(n) in normalize(value) for n in needles)
        return re.search(str(target), str(value), re.I) is not None  # matches


def _render(template: str, args: dict[str, Any]) -> str:
    values: dict[str, Any] = defaultdict(lambda: "?")
    for k, v in (args or {}).items():
        values[k] = v
        if as_number(v) is not None:
            values[f"{k}_inr"] = inr(v)
    try:
        return template.format_map(values)
    except (ValueError, IndexError):
        return template
