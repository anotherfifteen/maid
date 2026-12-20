#!/usr/bin/env python3
"""Did a maid report say the things the real-tools bench found missing (2026-12-20)? One row per
program, for one or more run folders (DIR/<p>/report.json and report.md), so an old run and a new
one sit side by side:

    reportcheck.py DIR [DIR ...] [--programs p1 p2 ...]

Columns: run status; whole-program summary written (rollup done) and how many claims it kept;
functions with a model claim / own functions; functions the time limit left unread; the command-line
interface list and the effects list present (rules, fixes 3 and 5); share of the summary page's
model claims that only restate wiring (fix 4: should be 0 in new runs). Automatic and structural:
it says whether a report has these parts, not whether they are right; options.py scores the
interface against the sources, and the blind sheets grade truth.
"""

from __future__ import annotations

import json
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "..", "src"))

from maid.bottomup import MECHANICAL  # noqa: E402

PROGS = ("dates huffman lru csvstat stackvm utf8 bigfact glob ledger maze roman bracket "
         "jo xxhsum cmark xq astyle").split()


def row(run: str, p: str) -> dict | None:
    jp, mp = os.path.join(run, p, "report.json"), os.path.join(run, p, "report.md")
    if not os.path.exists(jp):
        return None
    rep = json.load(open(jp))
    md = open(mp, encoding="utf-8", errors="replace").read() if os.path.exists(mp) else ""
    tasks = rep.get("tasks", [])
    roll = [t for t in tasks if t.get("kind") == "rollup"]
    funcs = [t for t in tasks if t.get("kind") == "func"]
    read = sum(1 for t in funcs if any(c.get("by", "model") == "model" for c in t.get("claims") or []))
    late = sum(1 for t in funcs if t.get("state") == "blocked" and "time limit" in str(t.get("blocked_reason") or ""))
    summ = md.split("## Coverage")[0]
    readings = summ.split("The model's readings", 1)[1] if "The model's readings" in summ else ""
    lines = [ln for ln in readings.splitlines() if ln.startswith("- ") and not ln.startswith("- and ")]
    mech = sum(1 for ln in lines if MECHANICAL.search(re.sub(r"\\(.)", r"\1", ln)))
    return {"status": rep.get("status"), "rollup": bool(roll and roll[0].get("state") == "done"),
            "rollup_claims": sum(len(t.get("claims") or []) for t in roll),
            "funcs_read": read, "funcs": len(funcs), "unread_time_limit": late,
            "interface": "Command-line interface, as the code shows it:" in md,
            "effects": "What it does to the outside" in md,
            "summary_wiring": f"{mech}/{len(lines)}"}


def main(argv=None) -> None:
    argv = sys.argv[1:] if argv is None else argv
    if not argv:
        sys.exit(__doc__)
    progs = PROGS
    if "--programs" in argv:
        i = argv.index("--programs")
        progs, argv = argv[i + 1:], argv[:i]
    for run in argv:
        print(f"== {run}")
        print("| program | status | summary written | its claims | functions read | unread at limit "
              "| interface list | effects list | wiring in summary |")
        print("|---|---|---|---|---|---|---|---|---|")
        for p in progs:
            r = row(run, p)
            if r:
                print(f"| {p} | {r['status']} | {r['rollup']} | {r['rollup_claims']} | {r['funcs_read']}/{r['funcs']} "
                      f"| {r['unread_time_limit']} | {r['interface']} | {r['effects']} | {r['summary_wiring']} |")


if __name__ == "__main__":
    main()
