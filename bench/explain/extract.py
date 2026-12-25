"""Blind sheet of `maid explain`'s sentences beside the same runs' rollup claims (PLAN.md).
usage: extract.py RUNS OUT [--failed TOOL ...] TOOL ...      RUNS/<tool>/maid.db; needs maid on the path. Prints counts only.
Every TOOL must be finished (done.txt); one named with --failed is not, and its options count as not explained. A sheet
is written once: with another draw the same ids would mean other sentences than the ones already graded."""
import argparse
import hashlib
import json
import os
import random
import sys

from maid import explain, spec
from maid.db import connect
from maid.report import collect

OPTIONS, PROGRAM, HELD, ROLLUP = 6, 12, 5, 5
KEY = "key-DO-NOT-OPEN-BEFORE-GRADING.json"


def draw(con, g: random.Random, failed: bool = False) -> tuple[list[dict], list[dict]]:
    """(rows to grade, the options drawn) of one run. Of a failed one, what was explained before it stopped does not count."""
    x, s = None if failed else explain.load(con), spec.load(con)
    x = x or {"parts": []}
    if not s:
        raise SystemExit("a run without computed contracts: maid explain did not start on it")
    rows: list[dict] = []
    opts = [p for p in x["parts"] if p["part"] == "option"]
    n = max(len(opts), s["counts"]["options"])  # an option without a part, for whatever reason, counts as not explained
    picked, drawn = [], []
    for k in sorted(g.sample(range(n), min(OPTIONS, n))):
        p = opts[k] if k < len(opts) else {"part": "option", "title": f"(option {k + 1}: no part)", "claims": []}
        said = [c for c in p["claims"] if c["shown"]]
        drawn.append(p)
        picked.append({"option": p["title"], "shown": len(said)})
        rows += [{"src": "option", "about": "option " + p["title"], "option": p["title"], "claim": c["claim"], "sure": c.get("sure")} for c in said]
    whole = [p for p in x["parts"] if p["part"] == "program"]
    told = [{"src": "program", "about": "the program", "part": p["title"], "claim": c["claim"], "sure": c.get("sure")}
            for p in whole for c in p["claims"] if c["shown"]]
    # only of options drawn: a sentence on a seventh option could be nothing but a held one
    held = [{"src": "held", "about": "option " + p["title"] if p["part"] == "option" else "the program", "part": p["title"],
             "claim": c["claim"], "sure": c.get("sure"), "held": c.get("held")} for p in drawn + whole for c in p["claims"] if not c["shown"]]
    roll = [{"src": "rollup", "about": "the program", "claim": c["claim"], "sure": c.get("sure")} for t in collect(con)["tasks"]
            if t["kind"] == "rollup" for c in t["claims"] if c.get("by", "model") == "model"]
    for xs, most in ((told, PROGRAM), (held, HELD), (roll, ROLLUP)):
        rows += g.sample(xs, min(most, len(xs)))
    return rows, picked


def main(argv: list[str]) -> None:
    ap = argparse.ArgumentParser(usage=__doc__)
    ap.add_argument("runs")
    ap.add_argument("out")
    ap.add_argument("tools", nargs="+")
    ap.add_argument("--failed", action="append", default=[], metavar="TOOL")
    a = ap.parse_args(argv)
    if any(os.path.exists(os.path.join(a.out, f)) for f in ("sheet.json", KEY)):
        sys.exit(f"{a.out} has a sheet already; it is left as it is")
    open_ = [p for p in a.tools if p not in a.failed and not os.path.exists(os.path.join(a.runs, p, "done.txt"))]
    if open_:
        sys.exit(f"not finished: {', '.join(open_)}. No sheet yet: run the job again, or name them with --failed")
    os.makedirs(a.out, exist_ok=True)
    g = random.Random(20261228)
    rows, options = [], {}
    for p in sorted({*a.tools, *a.failed}):
        con = connect(os.path.join(a.runs, p, "maid.db"))
        got, options[p] = draw(con, g, p in a.failed)
        rows += [{"program": p, **r} for r in got]
        c = (explain.load(con) or {"counts": None})["counts"]
        print(p, len(got), "to grade |", explain.line(c) if c else "no explanation", flush=True)
    g.shuffle(rows)
    of = hashlib.sha256(json.dumps(rows, sort_keys=True).encode()).hexdigest()[:6]  # verdicts on another sheet fit no id here
    key = {f"{of}-{i}": r for i, r in enumerate(rows)}
    with open(os.path.join(a.out, KEY), "w") as f:
        json.dump({"rows": key, "options": options}, f)
    with open(os.path.join(a.out, "sheet.json"), "w") as f:
        json.dump([{"id": i, "program": r["program"], "about": r["about"], "claim": r["claim"]} for i, r in key.items()], f, indent=0)
    print(len(rows), "to grade")


if __name__ == "__main__":
    main(sys.argv[1:])
