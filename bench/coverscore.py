"""How much of each program a run describes, beside how much of what it says is true.

Accuracy alone rewards silence: a report with ten sure claims about a thousand functions can be 100% true.
One row per run: the share of functions with a computed contract and with a model reading, the share of
command-line options whose effect is shown, the graded truth of the kept claims, and the share of inputs a
program rebuilt from the report gets right (bench/rebuild).

    python bench/coverscore.py runs/*/ [--graded sheets/*.jsonl] [--rebuilt rebuilt/report/scores.json]

A graded sheet or a rebuilt program belongs to the run whose folder (or whose binary) has its name.
"""

from __future__ import annotations

import argparse
import json
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "src"))
from maid.accuracy import score, wilson  # noqa: E402

READ = ("verified", "interpreted", "partly interpreted")


def measure(report: dict) -> dict[str, tuple[int, int] | None]:
    """Counts (how many, of how many) from one report.json; None for what the run did not measure."""
    s = (report.get("spec") or {}).get("counts")
    k = (report.get("knowledge") or {}).get("functions") or {}
    n = s["functions"] if s else sum(k.values())
    return {"contract": (s["contracts"], n) if s else None, "whole": (s["full"], n) if s else None,
            "model": (sum(k.get(g, 0) for g in READ), n) if k else None,
            "options": (s["options_explained"], s["options"]) if s and s["options"] else None}


def share(x: tuple[int, int] | None) -> str:
    return f"{x[0]}/{x[1]} {x[0] / x[1]:.0%}" if x and x[1] else "-"


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("runs", nargs="+", help="run folders that hold a report.json")
    ap.add_argument("--graded", nargs="*", default=[], help="graded claim sheets (maid accuracy), PROGRAM.jsonl or PROGRAM-*.jsonl")
    ap.add_argument("--rebuilt", help="scores.json of bench/rebuild's report arm")
    ap.add_argument("--json", help="write the numbers here too")
    a = ap.parse_args(argv)
    graded: dict[str, list[dict]] = {}
    for path in a.graded:
        with open(path) as f:
            graded.setdefault(os.path.basename(path).removesuffix(".jsonl").split("-")[0], []).extend(json.loads(ln) for ln in f if ln.strip())
    rebuilt = json.load(open(a.rebuilt))["programs"] if a.rebuilt else {}
    rows = {}
    for d in a.runs:
        with open(os.path.join(d, "report.json")) as f:
            rep = json.load(f)
        names = [os.path.basename(os.path.normpath(d)), os.path.basename((rep.get("binary") or {}).get("path") or "").split(".")[0]]
        m = measure(rep)
        sheet = next((graded[n] for n in names if n in graded), None)
        g = score(sheet) if sheet else None
        m["true"] = (g["kept_true"], g["kept_true"] + g["kept_false"]) if g else None
        r = next((rebuilt[n] for n in names if n in rebuilt), None)
        m["rebuilt"] = (r["pass"], r["cases"]) if r and "pass" in r else None
        rows[names[0]] = m
    cols = [("contract", "contracts"), ("whole", "whole ones"), ("model", "model reading"), ("options", "options"), ("true", "claims true"),
            ("rebuilt", "rebuilt right")]
    print("| program | " + " | ".join(t for _, t in cols) + " |\n|" + "---|" * (len(cols) + 1))
    for name, m in rows.items():
        print(f"| {name} | " + " | ".join(share(m[c]) for c, _ in cols) + " |")
    total = {}
    for c, _ in cols:
        xs = [m[c] for m in rows.values() if m[c]]
        total[c] = (sum(x[0] for x in xs), sum(x[1] for x in xs)) if xs else None
    print("| **all** | " + " | ".join(share(total[c]) for c, _ in cols) + " |")
    if total["true"]:
        lo, hi = wilson(*total["true"])
        print(f"\nclaims true: 95% interval {lo:.0%} to {hi:.0%}")
    if a.json:
        with open(a.json, "w") as f:
            json.dump({"programs": rows, "all": total}, f, indent=1)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
