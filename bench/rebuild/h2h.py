#!/usr/bin/env python3
"""Head-to-head bookkeeping (PROTOCOL.md): the budget maid used, and compute cost per binary.

    h2h.py budget --runs RUNS --program P     tokens maid's run used (arm C), for arm B's --token-budget
    h2h.py cost --arm C=RUNS/{p} --arm B=BASE/{p} [--arm A=...]   per arm: tokens, seconds, dollars per binary

A maid run folder's usage is report.json "usage" (per purpose: calls, prompt and completion tokens,
seconds); a baseline folder's is meta.json.
"""

from __future__ import annotations

import argparse
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
from rebuild import ALL


def _counters(u) -> list[dict]:
    """The innermost counter dicts of a usage record. maid stores role -> purpose -> counters
    ({"author": {"claims": {"prompt_tokens": ...}}, "judge": {...}}); older records and baseline.py
    one level less. Summing only the top level read 0 for every maid run (job 96, 2026-12-16)."""
    if not isinstance(u, dict):
        return []
    if any(k in u for k in ("prompt_tokens", "completion_tokens")):
        return [u]
    return [c for v in u.values() for c in _counters(v)]


def _maid_usage(path: str) -> dict | None:
    rj, db = os.path.join(path, "report.json"), os.path.join(path, "maid.db")
    u = wall = None
    if os.path.exists(rj):
        with open(rj) as f:
            rep = json.load(f)
        u, wall = rep.get("usage"), rep.get("elapsed_s")
    if (not _counters(u) or not wall) and os.path.exists(db):     # the run's own record
        import sqlite3
        con = sqlite3.connect(f"file:{db}?mode=ro", uri=True)
        try:
            row = con.execute("SELECT v FROM meta WHERE k = 'usage'").fetchone()
            el = con.execute("SELECT v FROM meta WHERE k = 'elapsed'").fetchone()
        except sqlite3.Error:
            row = el = None
        finally:
            con.close()
        if not _counters(u):
            u = json.loads(row[0]) if row and row[0] else None
        wall = wall or (float(el[0]) if el and el[0] else None)
    cs = _counters(u)
    if not cs:
        return None
    return {"prompt": sum(int(c.get("prompt_tokens") or 0) for c in cs),
            "completion": sum(int(c.get("completion_tokens") or 0) for c in cs),
            "model_seconds": round(sum(float(c.get("seconds") or 0) for c in cs), 1),
            "wall_seconds": wall or None, "dollars": None}       # arm C runs the local model


def usage(path: str) -> dict | None:
    if os.path.exists(os.path.join(path, "report.json")) or os.path.exists(os.path.join(path, "maid.db")):
        return _maid_usage(path)
    mj = os.path.join(path, "meta.json")
    if os.path.exists(mj):
        with open(mj) as f:
            m = json.load(f)
        return {"prompt": m.get("prompt_tokens", 0), "completion": m.get("completion_tokens", 0),
                "model_seconds": m.get("seconds"), "wall_seconds": m.get("seconds"), "dollars": m.get("dollars")}
    return None


def check(path: str) -> list[str]:
    """What is wrong with a maid run folder for this bench: [] when it is usable."""
    bad = [f"no {n}" for n in ("report.json", "report.md", "claims.jsonl") if not os.path.exists(os.path.join(path, n))]
    u = _maid_usage(path) if not bad else None
    if not bad and not (u and u["prompt"] + u["completion"] > 0):
        bad.append("no model usage recorded")
    return bad


def main(argv=None) -> None:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    b = sub.add_parser("budget"); b.add_argument("--runs", required=True); b.add_argument("--program", required=True)
    c = sub.add_parser("cost"); c.add_argument("--arm", action="append", required=True)
    k = sub.add_parser("check", help="exit 1, saying why, if a maid run folder is unusable here")
    k.add_argument("run")
    a = ap.parse_args(argv)
    if a.cmd == "check":
        bad = check(a.run)
        if bad:
            print(f"{a.run}: " + "; ".join(bad))
            raise SystemExit(1)
        return
    if a.cmd == "budget":
        u = usage(os.path.join(a.runs, a.program))
        print((u["prompt"] + u["completion"]) if u else 0)
        return
    print(f"{'arm':6s} {'binaries':>8s} {'tokens/binary':>14s} {'model s/binary':>15s} {'$/binary':>9s}")
    for arm, pat in (x.split("=", 1) for x in a.arm):
        us = [u for p in ALL if (u := usage(pat.replace("{p}", p)))]
        if not us:
            print(f"{arm:6s} {0:8d}")
            continue
        tok = sum(u["prompt"] + u["completion"] for u in us) / len(us)
        sec = sum(float(u["model_seconds"] or 0) for u in us) / len(us)
        dol = [u["dollars"] for u in us if u["dollars"] is not None]
        print(f"{arm:6s} {len(us):8d} {tok:14.0f} {sec:15.1f} {(sum(dol) / len(dol)) if dol else 0:9.3f}")


if __name__ == "__main__":
    main()
