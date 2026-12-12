"""Gate-side ablation on graded banks: leave one gate subsystem out at a time, recorded judge verdicts."""
import json, os, sys, collections
from maid import accuracy, accstats
from maid.db import connect
from maid.binary import Binary
from maid.claimcheck import Checker
from maid.blindcheck import BlindChecker
from maid.binary import open_binary as ob
from maid.calibrate import KeepGate, load as cload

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

ARMS = {  # name: (symbolic, blind, ignore struck_by set)
    "full": (True, True, set()),
    "-symbolic": (False, True, set()),
    "-blind": (True, False, set()),
    "-critic": (True, True, {"critic"}),
    "-judge": (True, True, {"judge"}),
    "-judge-critic": (True, True, {"judge", "critic"}),
    "validator only": (False, False, {"judge", "critic"}),
}


def run(rows, db, binpath, sym, bl, ignore, gate=None):
    con = connect(db)
    b = Binary(binpath)
    chk = Checker(ob(binpath)) if sym else None
    bc = BlindChecker(ob(binpath)) if bl else None
    out = accuracy.replay(rows, con, None, b.known_names(), "interpretive", chk, bc, gate)
    for r in out:
        if not r["replay_kept"] and (r.get("replay_why") or "").startswith("recorded:") and r.get("struck_by") in ignore:
            r["replay_kept"] = True
    return out


def main():
    gate = None
    if "--calib" in sys.argv:
        gate = KeepGate(cload(R + "calibration-4b-combo.json"))
        arms = {"full+calibration": (True, True, set())}
    else:
        arms = ARMS
    res = collections.defaultdict(list)
    for grp, f, db, binp, prog in BANKS:
        rows = [r for r in accuracy.load(f) if r.get("true") is not None and (prog is None or r.get("program") == prog)]
        for r in rows:
            r["_bank"] = f.split("/")[-1] + (prog or "")
            r["func"] = f"{r['_bank']}:{r.get('func')}"  # cluster by function within a run
        for arm, (s, bl, ig) in arms.items():
            out = run(rows, db, binp, s, bl, ig, gate)
            res[(grp, arm)].extend(out)
    groups = sorted({g for g, _ in res})
    table = []
    for g in groups + ["ALL"]:
        full = [r for (gg, a), rs in res.items() if (gg == g or g == "ALL") and a == ("full" if "full" in arms else "full+calibration") for r in rs]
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
            if arm not in ("full", "full+calibration") or "--calib" in sys.argv:
                # paired vs recorded-gate "full" arm on the same claims
                paired = []
                fmap = {(r["_bank"], r["n"]): r for r in full}
                for r in rs:
                    x = dict(r)
                    x["a"] = fmap[(r["_bank"], r["n"])]["replay_kept"] if "--calib" not in sys.argv else r["kept"]
                    paired.append(x)
                c = accstats.compare_paired(paired, "a", "replay_kept")
                row["vs_full"] = {k2: c[k2] for k2 in c if k2 in ("kept_true_rate_diff", "false_now_struck", "true_now_kept",
                                                                  "true_now_struck", "false_now_kept", "sign_p")}
                row["vs_full"]["diff_ci"] = c["kept_true_rate_diff_interval"]
            table.append(row)
            print(json.dumps(row))


main()
