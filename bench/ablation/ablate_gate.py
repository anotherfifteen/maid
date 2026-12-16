"""Gate-side ablation on graded banks: leave one gate subsystem out at a time, recorded judge verdicts.

Part 1 of docs/ABLATION.md ran this at commit 019d96b, with blind-question, critic and calibration
arms. Those subsystems are gone now (the cut list); recorded critic and blind strikes are ignored,
so "full" is today's gate. --shapes also counts which symbolic claim shapes decided a claim."""
import json, os, sys, collections
from maid import accuracy, accstats
from maid.db import connect
from maid.binary import Binary
from maid.claimcheck import Checker
from maid.binary import open_binary as ob

PF = os.environ.get("PROJECT_FILES", "/mnt/project-files/")
AO = PF + "accuracy-owner/"
HB = os.environ.get("HELDOUT_BUILD", "heldout-build/")  # heldout-build.tar.gz unpacked
R = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "accuracy") + "/"
COMBO = R + "combo.strip"
BANKS = [  # group, graded file, db, binary, program filter
    ("combo-4b", R + "combo-4b-20261208.jsonl", R + "combo-4b-20261208.db", COMBO, None),
    ("combo-4b", R + "combo-4b-20261208-pr27.jsonl", R + "combo-4b-20261208-pr27.db", COMBO, None),
    ("combo-4b", R + "combo-4b-20261208-iter2.jsonl", R + "combo-4b-20261208-iter2.db", COMBO, None),
    ("combo-4b", R + "combo-4b-20261209-size.jsonl", R + "combo-4b-20261209-size.db", COMBO, None),
    ("combo-4b", AO + "calib-control-graded.jsonl", PF + "calib-control-maid.db", COMBO, None),
    ("combo-4b", AO + "calib2-control-graded.jsonl", PF + "calib2-control-maid.db", COMBO, None),
    ("combo-9b", R + "combo-9b-20261209-size.jsonl", R + "combo-9b-20261209-size.db", COMBO, None),
] + [("heldout-9b", AO + f"heldout-9b-{p}-graded.jsonl", PF + f"heldout-9b-{p}-maid.db", HB + f"{p}.strip", None)
     for p in ("kvstore", "rle", "beacon", "tok")] + [
    ("heldout-4b", AO + "heldout-4b-opus-regraded.jsonl", PF + f"heldout-4b-{p}-maid.db", HB + f"{p}.strip", p)
    for p in ("kvstore", "rle", "beacon", "tok")]

GONE = {"critic", "blind", "calibration"}  # recorded strikes by removed subsystems no longer happen
ARMS = {  # name: (symbolic, ignore struck_by set)
    "full": (True, GONE),
    "-symbolic": (False, GONE),
    "-judge": (True, GONE | {"judge"}),
    "validator only": (False, GONE | {"judge"}),
}
FIRED = collections.Counter()  # shape name -> claims it proved or refuted


def _count(chk):
    for name in dir(chk):
        fn = getattr(chk, name)
        if name.startswith("_") and not name.startswith("__") and callable(fn) and \
                fn.__code__.co_varnames[:3] == ("self", "text", "task"):
            def wrap(text, task, fn=fn, name=name):
                facts = fn(text, task)
                if any(f.result != "unknown" for f in facts):
                    FIRED[name] += 1
                else:
                    FIRED[name] += 0
                return facts
            setattr(chk, name, wrap)
    return chk


def run(rows, db, binpath, sym, ignore):
    con = connect(db)
    b = Binary(binpath)
    chk = _count(Checker(ob(binpath))) if sym else None
    out = accuracy.replay(rows, con, None, b.known_names(), "interpretive", chk)
    for r in out:
        if not r["replay_kept"] and (r.get("replay_why") or "").startswith("recorded:") and r.get("struck_by") in ignore:
            r["replay_kept"] = True
    return out


def main():
    arms = ARMS
    res = collections.defaultdict(list)
    for grp, f, db, binp, prog in BANKS:
        rows = [r for r in accuracy.load(f) if r.get("true") is not None and (prog is None or r.get("program") == prog)]
        for r in rows:
            r["_bank"] = f.split("/")[-1] + (prog or "")
            r["func"] = f"{r['_bank']}:{r.get('func')}"  # cluster by function within a run
        for arm, (s, ig) in arms.items():
            out = run(rows, db, binp, s, ig)
            res[(grp, arm)].extend(out)
    groups = sorted({g for g, _ in res})
    table = []
    for g in groups + ["ALL"]:
        full = [r for (gg, a), rs in res.items() if (gg == g or g == "ALL") and a == "full" for r in rs]
        for arm in arms:
            rs = [r for (gg, a), x in res.items() if (gg == g or g == "ALL") and a == arm for r in x]
            k = [r for r in rs if r["replay_kept"]]
            kt = sum(r["true"] for r in k)
            ts = sum(1 for r in rs if r["true"] and not r["replay_kept"])
            fs = sum(1 for r in rs if not r["true"] and not r["replay_kept"])
            fk = len(k) - kt
            iv = accstats.bootstrap(rs, lambda xs: accstats.kept_rate(xs, "replay_kept"))
            row = dict(group=g, arm=arm, claims=len(rs), kept=len(k), kept_true=kt, false_kept=fk,
                       true_struck=ts, false_struck=fs, kept_rate=round(kt / len(k), 3) if k else None,
                       ci=[round(x, 3) for x in iv] if iv else None)
            if arm != "full":
                # paired vs recorded-gate "full" arm on the same claims
                paired = []
                fmap = {(r["_bank"], r["n"]): r for r in full}
                for r in rs:
                    x = dict(r)
                    x["a"] = fmap[(r["_bank"], r["n"])]["replay_kept"]
                    paired.append(x)
                c = accstats.compare_paired(paired, "a", "replay_kept")
                row["vs_full"] = {k2: c[k2] for k2 in c if k2 in ("kept_true_rate_diff", "false_now_struck", "true_now_kept",
                                                                  "true_now_struck", "false_now_kept", "sign_p")}
                row["vs_full"]["diff_ci"] = c["kept_true_rate_diff_interval"]
            table.append(row)
            print(json.dumps(row))
    if "--shapes" in sys.argv:  # counted once per arm with symbolic on
        print(json.dumps({"shapes_decided": dict(sorted(FIRED.items(), key=lambda kv: -kv[1]))}))


main()
