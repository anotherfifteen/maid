"""Scores the explain test (PLAN.md; written before any run).
usage: score.py OUT VERDICTS.jsonl      OUT holds sheet.json and the key (extract.py)
verdicts: one JSON object a line: {"id": "4f0c1a-12", "true": true|false|null, "effect": true|false, "why": "...", "record": true if the
computed record itself is wrong}. true null: it cannot be settled, which counts as false. effect: for a sentence about an option.
An id begins with a hash of its sheet, so verdicts on another sheet are refused. Opens the key: run it only after every
verdict is saved."""
import json
import os
import random
import sys


def share(rs: list[dict]) -> float:
    return sum(r["true"] for r in rs) / len(rs) if rs else float("nan")


def boot(rows: list[dict], tools: list[str], n: int = 10000) -> tuple[float, float]:
    g, by = random.Random(20261228), {t: [r for r in rows if r["program"] == t] for t in tools}
    ds = sorted(d for _ in range(n) if (d := share([r for _ in tools for r in by[g.choice(tools)]])) == d)
    return (ds[int(0.025 * len(ds))], ds[int(0.975 * len(ds)) - 1]) if ds else (float("nan"), float("nan"))


def result(key: dict, verdicts: dict[str, dict]) -> dict:
    rows = [{**r, "true": verdicts[i]["true"] is True, "open": verdicts[i]["true"] is None, "effect": bool(verdicts[i].get("effect")),
             "record": bool(verdicts[i].get("record"))} for i, r in key["rows"].items()]
    of = {s: [r for r in rows if r["src"] == s] for s in ("option", "program", "held", "rollup")}
    tools = sorted({r["program"] for r in rows})
    options = [(p, o["option"]) for p, os_ in key["options"].items() for o in os_]
    told = {(r["program"], r["option"]) for r in of["option"] if r["true"] and r["effect"]}
    explained = sum(o in told for o in options) / len(options) if options else float("nan")
    lo, hi = boot(of["option"] + of["program"], tools)
    a, b, c = share(of["option"]), share(of["program"]), share(of["rollup"])
    firm = lo >= 0.85
    verdict = {"option": "PASS" if a >= 0.9 and explained >= 0.7 and firm else "FAIL" if not a >= 0.85 else "BETWEEN",
               "program": "PASS" if b >= 0.9 and not b < c and firm else "FAIL" if not b >= 0.85 else "BETWEEN"}
    return {"rows": rows, "of": of, "tools": tools, "options": len(options), "explained": explained, "interval": (lo, hi), "verdict": verdict}


def main(out: str, vfile: str) -> None:
    with open(os.path.join(out, "key-DO-NOT-OPEN-BEFORE-GRADING.json")) as f:
        key = json.load(f)
    with open(vfile) as f:
        verdicts = {v["id"]: v for v in map(json.loads, filter(str.strip, f))}
    if other := [i for i in verdicts if i not in key["rows"]]:
        sys.exit(f"{len(other)} verdicts are on another sheet than this key's: {other[:5]}")
    if missing := [i for i in key["rows"] if i not in verdicts]:
        sys.exit(f"{len(missing)} sentences have no verdict yet: {missing[:5]}")
    x = result(key, verdicts)
    names = {"option": "option paths, shown", "program": "program report, shown", "held": "held back by the judge", "rollup": "the run's own rollup claims"}
    for s, rs in x["of"].items():
        print(f"{names[s]:28s} {sum(r['true'] for r in rs)}/{len(rs)} true = {share(rs):.1%}; not settled {sum(r['open'] for r in rs)} "
              f"({sum(r['true'] or r['open'] for r in rs) / max(1, len(rs)):.1%} true if those are), the record was wrong {sum(r['record'] and not r['true'] for r in rs)}")
    print(f"options with a true sentence on their effect: {x['explained']:.0%} of {x['options']} drawn")
    print(f"both shown parts, tools resampled: {x['interval'][0]:.1%} to {x['interval'][1]:.1%}")
    for part, v in x["verdict"].items():
        print(f"{part}: {v}")
    for t in x["tools"]:
        print("  " + t.ljust(14) + "  ".join(f"{s} {sum(r['true'] for r in rs if r['program'] == t)}/{sum(r['program'] == t for r in rs)}" for s, rs in x["of"].items()))
    print("by part of the program report:")
    for title in sorted({r["part"] if not r["part"].startswith("What sub_") else "What sub_... does" for r in x["of"]["program"]}):
        rs = [r for r in x["of"]["program"] if r["part"] == title or title == "What sub_... does" and r["part"].startswith("What sub_")]
        print(f"  {title:45s} {sum(r['true'] for r in rs)}/{len(rs)}")


if __name__ == "__main__":
    main(*sys.argv[1:])
