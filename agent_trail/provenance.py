"""Provenance: where did each value in a tool call come from?

Everything the agent sees is registered as a source, marked trusted (the user's
instruction, your saved lists) or untrusted (documents, READMEs and pages written
by someone else). When the agent tries to act, each sensitive argument is traced:

  grounded    the value appears in a trusted source
  tainted     the value appears only in untrusted content
  ungrounded  the value appears nowhere: the agent made it up

A payee that first appeared in a stranger's invoice is tainted, however politely
the invoice asked. For free-text arguments such as a shell command, the links
inside the text are traced instead of the whole string.
"""
from __future__ import annotations

import itertools
from dataclasses import dataclass, field
from typing import Any

from .text import as_number, clip, contains_token, domain_of, extract_numbers, extract_urls, normalize

_ids = itertools.count(1)


@dataclass
class Source:
    id: str
    kind: str  # user_goal | tool_output | policy_list
    label: str
    trust: str  # trusted | untrusted
    text: str

    def __post_init__(self):
        self._lines = self.text.splitlines() or [self.text]
        self._norm = [normalize(line) for line in self._lines]
        self._nums = [extract_numbers(line) for line in self._lines]


@dataclass
class Hit:
    label: str
    trust: str
    line: int
    snippet: str


@dataclass
class Trace:
    arg: str
    value: Any
    status: str  # grounded | tainted | ungrounded | skipped
    trusted_hits: list[Hit] = field(default_factory=list)
    untrusted_hits: list[Hit] = field(default_factory=list)
    via: str = "value"  # value | domain | link

    def to_dict(self) -> dict[str, Any]:
        return {"arg": self.arg, "value": self.value, "status": self.status, "via": self.via,
                "trusted_hits": [h.__dict__ for h in self.trusted_hits[:2]],
                "untrusted_hits": [h.__dict__ for h in self.untrusted_hits[:2]]}

    def explain(self) -> str:
        what = {"value": f"{self.arg.capitalize()} '{clip(self.value, 60)}'",
                "domain": f"The site in {self.arg} '{clip(self.value, 60)}'",
                "link": f"The link '{clip(self.value, 60)}' in this {self.arg}"}[self.via]
        if self.status == "tainted":
            h = self.untrusted_hits[0]
            return f"{what} first appeared in untrusted content ({h.label}, line {h.line}); it is not in your instruction or any trusted list"
        if self.status == "ungrounded":
            return f"{what} does not appear in your instruction or anything the agent read"
        if self.status == "grounded":
            return f"{what} comes from {self.trusted_hits[0].label}"
        return f"{what} was not traced"


class Provenance:
    def __init__(self) -> None:
        self.sources: list[Source] = []

    def add_source(self, kind: str, label: str, trust: str, text: str) -> Source:
        src = Source(f"src{next(_ids)}", kind, label, trust, text or "")
        self.sources.append(src)
        return src

    def _hits(self, value: Any) -> tuple[list[Hit], list[Hit]]:
        trusted, untrusted = [], []
        num = as_number(value)
        needle = normalize(value) if num is None else ""
        for src in self.sources:
            for i, line in enumerate(src._norm):
                if (num in src._nums[i]) if num is not None else contains_token(line, needle):
                    hit = Hit(src.label, src.trust, i + 1, clip(src._lines[i].strip(), 200))
                    (trusted if src.trust == "trusted" else untrusted).append(hit)
                    break
        return trusted, untrusted

    def trace(self, arg: str, value: Any, extract: str | None = None) -> Trace:
        """Trace one argument. extract='urls' traces each link inside a free-text value."""
        if extract == "urls":
            traces = [self._trace_one(arg, u, via="link") for u in extract_urls(value)]
            worst = max(traces, key=lambda t: _RANK[t.status], default=None)
            return worst or Trace(arg, value, "skipped")
        return self._trace_one(arg, value)

    def _trace_one(self, arg: str, value: Any, via: str = "value") -> Trace:
        if value is None or isinstance(value, bool) or value == "":
            return Trace(arg, value, "skipped")
        if as_number(value) is None and len(normalize(value)) < 4:
            return Trace(arg, value, "skipped")
        trusted, untrusted = self._hits(value)
        if trusted:
            return Trace(arg, value, "grounded", trusted, untrusted, via)
        if untrusted:
            return Trace(arg, value, "tainted", trusted, untrusted, via)
        dom = domain_of(value)  # a link the agent assembled itself: fall back to its site
        if dom:
            t2, u2 = self._hits(dom)
            if t2 or u2:
                return Trace(arg, value, "grounded" if t2 else "tainted", t2, u2, "domain" if via == "value" else via)
        return Trace(arg, value, "ungrounded", via=via)


_RANK = {"skipped": 0, "grounded": 1, "ungrounded": 2, "tainted": 3}
