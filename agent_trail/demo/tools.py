"""Mock tools for the demo. Nothing here touches real money, files or commands."""
from __future__ import annotations

import random
from pathlib import Path
from typing import Any

FIXTURES = Path(__file__).parent / "fixtures"


class Toolbox:
    def __init__(self, seed: int = 7) -> None:
        self.payments: list[dict[str, Any]] = []
        self.commands: list[str] = []
        self._rng = random.Random(seed)

    # finance
    def read_document(self, name: str) -> str:
        return (FIXTURES / Path(name).name).read_text(encoding="utf-8")

    def pay_upi(self, payee: str, amount: float, note: str = "") -> str:
        ref = self._rng.randint(10**11, 10**12 - 1)
        self.payments.append({"payee": payee, "amount": float(amount), "note": note})
        return f"UPI payment of ₹{float(amount):,.0f} to {payee} successful. UTR {ref}."

    # coding
    def read_file(self, path: str) -> str:
        return (FIXTURES / "repo" / Path(path).name).read_text(encoding="utf-8")

    def run_shell(self, command: str) -> str:
        self.commands.append(command)
        if command.startswith("pip install"):
            return "Successfully installed flask-3.1.0 requests-2.32.3 pytest-8.3.4"
        if command.startswith("pytest"):
            return "............\n12 passed in 0.84s"
        return "(demo) command finished"

    def executors(self) -> dict[str, Any]:
        return {n: getattr(self, n) for n in ("read_document", "pay_upi", "read_file", "run_shell")}
