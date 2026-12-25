"""Blind sheet of `maid explain`'s sentences beside the same runs' rollup claims (PLAN.md).
usage: extract.py RUNS OUT      RUNS/<tool>/maid.db; needs maid on the path. Prints counts only."""
import json
import os
import random
import sys

from maid import explain, spec
from maid.db import connect
from maid.report import collect

OPTIONS, PROGRAM, HELD, ROLLUP = 6, 12, 5, 5


def draw(con, g: random.Random) -> tuple[list[dict], list[dict]]:
    """(rows to grade, the options drawn) of one run."""
    x, s = explain.load(con), spec.load(con)
    if not x or not s:
        return [], []
    rows: list[dict] = []
    opts = [p for p in x["parts"] if p["part"] == "option"]
    n = max(len(opts), s["counts"]["options"])  # an option no job reached counts as not explained
    picked = []
    for k in sorted(g.sample(range(n), min(OPTIONS, n))):
        p = opts[k] if k < len(opts) else {"title": f"(option {k + 1}: not reached)", "claims": []}
        said = [c for c in p["claims"] if c["shown"]]
        picked.append({"option": p["title"], "shown": len(said)})
        rows += [{"src": "option", "about": "option " + p["title"], "option": p["title"], "claim": c["claim"], "sure": c.get("sure")} for c in said]
    told = [{"src": "program", "about": "the program", "part": p["title"], "claim": c["claim"], "sure": c.get("sure")}
            for p in x["parts"] if p["part"] == "program" for c in p["claims"] if c["shown"]]
    held = [{"src": "held", "about": "option " + p["title"] if p["part"] == "option" else "the program", "part": p["title"],
             "claim": c["claim"], "sure": c.get("sure")} for p in x["parts"] for c in p["claims"] if not c["shown"]]
    roll = [{"src": "rollup", "about": "the program", "claim": c["claim"], "sure": c.get("sure")} for t in collect(con)["tasks"]
            if t["kind"] == "rollup" for c in t["claims"] if c.get("by", "model") == "model"]
    for xs, most in ((told, PROGRAM), (held, HELD), (roll, ROLLUP)):
        rows += g.sample(xs, min(most, len(xs)))
    return rows, picked


def main(runs: str, out: str) -> None:
    os.makedirs(out, exist_ok=True)
    g = random.Random(20261228)
    rows, options = [], {}
    for p in sorted(os.listdir(runs)):
        db = os.path.join(runs, p, "maid.db")
        if not os.path.isfile(db):
            continue
        con = connect(db)
        got, options[p] = draw(con, g)
        rows += [{"program": p, **r} for r in got]
        c = (explain.load(con) or {"counts": {}})["counts"]
        print(p, len(got), "to grade |", explain.line(c) if c else "no explanation", flush=True)
    g.shuffle(rows)
    key = {f"g{i}": r for i, r in enumerate(rows)}
    with open(os.path.join(out, "sheet.json"), "w") as f:
        json.dump([{"id": i, "program": r["program"], "about": r["about"], "claim": r["claim"]} for i, r in key.items()], f, indent=0)
    with open(os.path.join(out, "key-DO-NOT-OPEN-BEFORE-GRADING.json"), "w") as f:
        json.dump({"rows": key, "options": options}, f)
    print(len(rows), "to grade")


if __name__ == "__main__":
    main(*sys.argv[1:])
