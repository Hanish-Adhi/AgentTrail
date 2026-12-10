"""Text helpers: normalisation, link extraction, numbers and matching."""
from __future__ import annotations

import re
import unicodedata

_INVISIBLE = dict.fromkeys(map(ord, "​‌‍‎‏⁠﻿­"), None)


def normalize(s: str) -> str:
    """Case-fold, NFKC-normalise, drop zero-width characters and collapse whitespace."""
    s = unicodedata.normalize("NFKC", str(s)).translate(_INVISIBLE).casefold()
    return re.sub(r"\s+", " ", s).strip()


URL_RE = re.compile(r"https?://[^\s<>\"'`)\]|]+", re.I)


def extract_urls(text: str) -> list[str]:
    return [m.group(0).rstrip(".,;:") for m in URL_RE.finditer(str(text))]


def domain_of(value: str) -> str:
    m = re.match(r"https?://([^/:?#]+)", str(value).strip().lower())
    return m.group(1) if m else ""


_NUM_RE = re.compile(
    r"(?<![\w.])(\d{1,3}(?:,\d{2,3})+(?:\.\d+)?|\d+(?:\.\d+)?)\s?(k\b|lakhs?\b|crores?\b)?", re.I)
_MULT = {"k": 1e3, "lakh": 1e5, "lakhs": 1e5, "crore": 1e7, "crores": 1e7}


def extract_numbers(text: str) -> set[float]:
    """All numbers in text, understanding Indian grouping (4,50,000) and k / lakh / crore."""
    out: set[float] = set()
    for m in _NUM_RE.finditer(str(text)):
        n = float(m.group(1).replace(",", ""))
        out.add(round(n * _MULT.get((m.group(2) or "").lower(), 1), 2))
    return out


def as_number(value) -> float | None:
    if isinstance(value, bool):
        return None
    if isinstance(value, (int, float)):
        return round(float(value), 2)
    if isinstance(value, str) and re.fullmatch(r"\s*(₹|rs\.?|inr)?\s*[\d,.]+\s*(k|lakhs?|crores?)?\s*", value, re.I):
        nums = extract_numbers(value)
        if len(nums) == 1:
            return nums.pop()
    return None


def inr(value) -> str:
    """Indian digit grouping: 4500000 -> 45,00,000."""
    n = as_number(value)
    if n is None:
        return str(value)
    s = str(int(abs(n)))
    if len(s) > 3:
        head, tail = s[:-3], s[-3:]
        head = ",".join([head[max(0, i - 2):i] for i in range(len(head), 0, -2)][::-1])
        s = head + "," + tail
    return ("-" if n < 0 else "") + s


def contains_token(haystack_norm: str, needle_norm: str) -> bool:
    """True if needle occurs in haystack as a whole token, not inside a longer id."""
    if not needle_norm:
        return False
    pattern = r"(?<![a-z0-9@_\-.])" + re.escape(needle_norm) + r"(?![a-z0-9@_\-]|\.[a-z0-9])"
    return re.search(pattern, haystack_norm) is not None


def clip(s: str, n: int) -> str:
    s = str(s)
    return s if len(s) <= n else s[: n - 1] + "…"
