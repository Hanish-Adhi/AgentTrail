"""Command line: python -m agent_trail <command>

  serve    run the dashboard (open http://127.0.0.1:8700)
  verify   check the trail's hash chain
  tamper   edit a past record to show verify catching it
"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path


def _serve(a):
    import uvicorn

    from .server import create_app
    print(f"\n  Agent Trail prototype is running: open http://{a.host}:{a.port}\n")
    uvicorn.run(create_app(a.policy, a.data), host=a.host, port=a.port, log_level="warning")


def _verify(a):
    from .trail import Trail
    v = Trail(Path(a.data) / "trail.db").verify()
    if v["ok"]:
        print(f"Trail intact: {v['events']} events, every hash matches.")
    else:
        print("Trail TAMPERED:")
        for i in v["issues"]:
            print(f"  #{i['seq']}  {i['message']}")
    sys.exit(0 if v["ok"] else 1)


def _tamper(a):
    from .trail import Trail
    t = Trail(Path(a.data) / "trail.db").tamper(a.seq)
    print(f"Edited event #{t['seq']}: {t['change']}. Now run: python -m agent_trail verify")


def main(argv: list[str] | None = None) -> None:
    ap = argparse.ArgumentParser(prog="agent_trail", description="Agent Trail prototype")
    sub = ap.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("serve", help="run the dashboard")
    s.add_argument("--host", default="127.0.0.1")
    s.add_argument("--port", type=int, default=8700)
    s.add_argument("--policy", help="policy YAML (default: built-in)")
    s.add_argument("--data", default=".agent_trail", help="folder for the trail database")
    s.set_defaults(fn=_serve)
    v = sub.add_parser("verify", help="check the trail's integrity")
    v.add_argument("--data", default=".agent_trail")
    v.set_defaults(fn=_verify)
    t = sub.add_parser("tamper", help="edit a past record (to show verify catching it)")
    t.add_argument("--data", default=".agent_trail")
    t.add_argument("--seq", type=int)
    t.set_defaults(fn=_tamper)
    a = ap.parse_args(argv)
    a.fn(a)


if __name__ == "__main__":
    main()
