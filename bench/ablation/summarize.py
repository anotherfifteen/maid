#!/usr/bin/env python3
"""Part 2 of the ablation study (docs/ABLATION.md): one table over the arms of job-ablation-9b.sh.

    for a in full full2 single nobottomup noledger nospecial; do
        python bench/selfplay/selfplay.py grade CORPUS --runs $a; done
    python bench/ablation/summarize.py CORPUS [--arms full,full2,...] [--gate]

Per arm: model claims, kept, kept-true rate (95% interval resampling functions), raw true rate,
true claims struck, functions interpreted or verified, tokens and wall time; then each arm against
"full" on the programs both finished (kept true claims and kept-true rate, paired by program and build).
--gate also replays the full arm's graded claims without the judge or symbolic checks (the critic and
blind-question arms of the original run are gone with those subsystems; their recorded strikes are ignored).
"""

from __future__ import annotations

import argparse
import json
import os
import sys

from maid import accstats, accuracy, agentsbench
from maid.db import connect

ARMS = ["full", "full2", "single", "nobottomup", "noledger", "nospecial"]


def runs(corpus: str, arm: str):
    for p in sorted(os.listdir(corpus)):
        d = os.path.join(corpus, p, arm)
        if not os.path.isdir(d):
            continue
        for b in sorted(os.listdir(d)):
            rd = os.path.join(d, b)
            if os.path.exists(os.path.join(rd, "claims.jsonl")) and os.path.exists(os.path.join(rd, "maid.db")):
                yield p, b, rd


def arm_rows(corpus: str, arm: str) -> tuple[list[dict], dict[str, dict]]:
    rows, per = [], {}
    for p, b, rd in runs(corpus, arm):
        rs = [r for r in accuracy.load(os.path.join(rd, "claims.jsonl")) if r.get("by", "model") != "rules"]
        for r in rs:
            r["func"] = f"{p}/{b}:{r.get('func')}"
        rows += rs
        m = agentsbench.measure(connect(os.path.join(rd, "maid.db")), None, None)
        g = [r for r in rs if r.get("true") is not None]
        per[f"{p}/{b}"] = {  # one entry per build: a corpus may hold several builds of a program
            "rows": rs, "kept_true": sum(1 for r in g if r["kept"] and r["true"]),
            "kept_false": sum(1 for r in g if r["kept"] and not r["true"]), "m": m}
    return rows, per


def line(arm: str, rows: list[dict], per: dict) -> dict:
    g = [r for r in rows if r.get("true") is not None]
    k = [r for r in g if r["kept"]]
    iv = accstats.bootstrap(g, lambda xs: accstats.kept_rate(xs, "kept"))
    f = {"interpreted": 0, "verified": 0, "all": 0}
    tok = sec = 0.0
    for v in per.values():
        fn = v["m"]["functions"]
        f["interpreted"] += fn.get("interpreted", 0) + fn.get("partly interpreted", 0)
        f["verified"] += fn.get("verified", 0)
        f["all"] += sum(fn.values())
        u = v["m"]["usage_total"]
        tok += u["prompt_tokens"] + u["completion_tokens"]
        sec += v["m"]["elapsed_s"]
    return {"arm": arm, "runs": len(per), "programs": len({k.split("/")[0] for k in per}), "claims": len(rows), "graded": len(g), "kept": len(k),
            "kept_true": sum(r["true"] for r in k), "kept_rate": round(sum(r["true"] for r in k) / len(k), 3) if k else None,
            "kept_ci": [round(x, 3) for x in iv] if iv else None,
            "raw_rate": round(sum(r["true"] for r in g) / len(g), 3) if g else None,
            "true_struck": sum(1 for r in g if r["true"] and not r["kept"]),
            "funcs_explained": f"{f['interpreted'] + f['verified']}/{f['all']}",
            "mtokens": round(tok / 1e6, 2), "hours": round(sec / 3600, 2)}


def paired(base: dict, other: dict) -> dict:
    """Per-run differences in kept true and kept false claims, over the (program, build) runs both arms
    finished, so builds are paired with themselves."""
    common = sorted(set(base) & set(other))
    dt = [other[p]["kept_true"] - base[p]["kept_true"] for p in common]
    df = [other[p]["kept_false"] - base[p]["kept_false"] for p in common]
    return {"runs": len(common), "kept_true_diff": dt, "kept_false_diff": df,
            "kept_true_total": sum(dt), "kept_false_total": sum(df)}


def gate(corpus: str) -> list[dict]:
    """The full arm's graded claims replayed with one gate part left out (recorded judge verdicts)."""
    from maid.binary import Binary, open_binary
    from maid.claimcheck import Checker
    out = []
    gone = {"critic", "blind", "calibration"}
    arms = {"full": (1, gone), "-symbolic": (0, gone), "-judge": (1, gone | {"judge"}),
            "validator only": (0, gone | {"judge"})}
    res: dict[str, list[dict]] = {a: [] for a in arms}
    for p, b, rd in runs(corpus, "full"):
        rows = [r for r in accuracy.load(os.path.join(rd, "claims.jsonl")) if r.get("true") is not None]
        build = os.path.join(corpus, p, b + ".strip")
        if not os.path.exists(build):
            build = os.path.join(corpus, p, b + ".sym")
        for a, (s, ig) in arms.items():
            rs = accuracy.replay(rows, connect(os.path.join(rd, "maid.db")), None, Binary(build).known_names(),
                                 "interpretive", Checker(open_binary(build)) if s else None)
            for r in rs:
                if not r["replay_kept"] and (r.get("replay_why") or "").startswith("recorded:") and r.get("struck_by") in ig:
                    r["replay_kept"] = True
                r["func"] = f"{p}/{b}:{r.get('func')}"
            res[a] += rs
    for a, rs in res.items():
        k = [r for r in rs if r["replay_kept"]]
        out.append({"gate": a, "kept": len(k), "kept_true": sum(r["true"] for r in k),
                    "kept_rate": round(sum(r["true"] for r in k) / len(k), 3) if k else None,
                    "true_struck": sum(1 for r in rs if r["true"] and not r["replay_kept"])})
    return out


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("corpus")
    ap.add_argument("--arms", default=",".join(ARMS))
    ap.add_argument("--gate", action="store_true")
    a = ap.parse_args()
    per_arm = {}
    for arm in a.arms.split(","):
        rows, per = arm_rows(a.corpus, arm)
        if not per:
            print(f"{arm}: no graded runs", file=sys.stderr)
            continue
        per_arm[arm] = per
        print(json.dumps(line(arm, rows, per)))
    if "full" in per_arm:
        for arm, per in per_arm.items():
            if arm != "full":
                print(json.dumps({"vs_full": arm, **paired(per_arm["full"], per)}))
    if a.gate:
        for g in gate(a.corpus):
            print(json.dumps(g))
    return 0


if __name__ == "__main__":
    sys.exit(main())
