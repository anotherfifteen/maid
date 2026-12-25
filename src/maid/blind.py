"""Blind grading sheets: `maid accuracy sheet --blind` and `maid accuracy score --key`.

A plain sheet shows the grader what the gate decided about each claim, which can sway a close call. A
blind one has the claim, its program and its function, in shuffled order, and nothing about the run it
came from or the mark it got; those go to a key file, opened after the verdicts are saved.

Several runs of one program (arms) are drawn only from tasks that every arm finished: a slower arm that
meets its time limit finishes fewer functions, and other ones, so its claims would not be comparable.
A function the knowledge base told any arm about is left out for all of them, and a run that read
the program's own answers there is refused (kbhistory.told).
"""

from __future__ import annotations

import json
import random
from typing import Any

TARGET = {"rate": 0.90, "low": 0.85, "claims": 300, "programs": 25, "loss": 0.2}  # docs/ACCURACY.md, "The target"


def claims_of(con: Any) -> tuple[list[dict], set[tuple]]:
    """(the model's claims in this run's report with their marks, the tasks the run finished)."""
    from .report import collect, refuted

    rows, done, seen = [], set(), set()
    for t in collect(con)["tasks"]:
        if t["state"] != "done":
            continue
        task = (t["kind"], t["lo"], t["hi"], t["name"] or t["key"])
        done.add(task)
        for c, struck in [(c, False) for c in t["claims"]] + [(c, True) for c in t["disputed"]]:
            if c.get("by", "model") != "model" or (task, c["claim"]) in seen or struck and refuted(c):
                continue  # rules' claims are not the model's; what code or the critic refuted is struck out in the report
            seen.add((task, c["claim"]))  # "returns 0" of another function is another claim
            mark = "unsure" if struck or c.get("unsure") else "sure" if c.get("is_sure") else "unmarked"
            rows.append({"task": t["id"], "task_kind": t["kind"], "func": t["name"] or t["key"], "lo": t["lo"],
                         "claim": {k: c[k] for k in ("claim", "kind", "cites", "check") if k in c},
                         "mark": mark, "sure": c.get("sure"), "fact": bool(c.get("fact")) and not struck, "_task": task})
    return rows, done


def make(runs: list[tuple[str, str, Any]], size: int, seed: int) -> tuple[list[dict], dict, list[str]]:
    """runs: (arm, program, database). Returns the sheet, its key, and what was left out."""
    from .kbhistory import told

    arms = list(dict.fromkeys(a for a, _, _ in runs))
    got = {(a, p): claims_of(con) for a, p, con in runs}
    drawn, reports, notes, rng = [], [], [], random.Random(seed)
    known: dict[str, set[int]] = {}
    for a, p, con in runs:
        why, funcs = told(con)
        if why:
            raise ValueError(f"{p} of {a}: {why}, so its claims do not measure maid. Run it again with --kb off")
        known.setdefault(p, set()).update(funcs)
    for p in dict.fromkeys(p for _, p, _ in runs):
        missing = [a for a in arms if (a, p) not in got]
        if missing:
            notes.append(f"{p}: left out, no run in {', '.join(missing)}")
            continue
        every = set.intersection(*(got[a, p][1] for a in arms))
        if known[p]:
            n, every = len(every), {t for t in every if t[1] not in known[p]}
            notes.append(f"{p}: {n - len(every)} tasks left out: the knowledge base held an earlier finding or your verdict on "
                         "their functions")
        for a in arms:
            rows, done = got[a, p]
            fair = [r for r in rows if r["_task"] in every]
            if len(done) > len(every):
                notes.append(f"{p}: {len(done) - len(every)} of {len(done)} tasks of {a} are left out or not finished in every arm; "
                             f"their {len(rows) - len(fair)} claims are not drawn")
            reports.append({"arm": a, "program": p, "claims": len(rows), "tasks_done": len(done),
                            "stated": sum(r["mark"] != "unsure" for r in fair),  # of the tasks the claims are drawn from
                            "stated_anywhere": sum(r["mark"] != "unsure" for r in rows)})
            drawn += [{"arm": a, "program": p, **{k: v for k, v in r.items() if k != "_task"}}
                      for r in rng.sample(fair, min(size, len(fair)))]
    rng.shuffle(drawn)
    sheet = [{"id": f"g{n}", "program": r["program"], "func": r["func"], "lo": r["lo"], "claim": r["claim"]["claim"],
              "true": None, "borderline": False, "why": ""} for n, r in enumerate(drawn)]
    return sheet, {"arms": arms, "reports": reports, "claims": {f"g{n}": r for n, r in enumerate(drawn)}}, notes


def join(sheet: list[dict], key: dict) -> list[dict]:
    """The graded rows with what the key says of them. A borderline claim is one the grader could have called
    either way."""
    def said(i: str, r: dict, claim: str) -> tuple:
        return i, r["program"], r["func"], claim  # every sheet numbers its claims from g0
    if sorted(said(r["id"], r, r["claim"]) for r in sheet) != sorted(said(i, r, r["claim"]["claim"])
                                                                     for i, r in key["claims"].items()):
        raise ValueError("the sheet and the key do not hold the same claims")
    if all(r.get("true") is None for r in sheet):
        raise ValueError('no claim is graded yet: set "true" to true or false')
    return [{**key["claims"][r["id"]], "id": r["id"], "true": r.get("true"), "borderline": bool(r.get("borderline")),
             "why": r.get("why", "")} for r in sheet if r.get("true") is not None]


def _holds(r: dict) -> bool:
    return bool(r["true"]) and not r["borderline"]


def _interval(groups: list[Any], stat: Any, seed: int, draws: int = 4000) -> tuple[float, float] | None:
    if len(groups) < 2:
        return None
    rng = random.Random(seed)
    xs = sorted(stat(rng.choices(groups, k=len(groups))) for _ in range(draws))
    return xs[int(0.025 * draws)], xs[int(0.975 * draws)]


def _rate(groups: list[list[dict]]) -> float:
    n = sum(map(len, groups))
    return sum(_holds(r) for g in groups for r in g) / n if n else 0.0


def score(rows: list[dict], key: dict, seed: int = 1) -> dict:
    """Per arm: the share of claims true as written, borderline ones counted false, with an interval that
    resamples the programs; and each arm against the first."""
    programs = list(dict.fromkeys(r["program"] for r in rows))
    by = {(a, p): [r for r in rows if r["arm"] == a and r["program"] == p] for a in key["arms"] for p in programs}
    out: dict = {"programs": len(programs), "ungraded": len(key["claims"]) - len(rows), "arms": {}}
    for a in key["arms"]:
        mine = [r for r in rows if r["arm"] == a]
        n_stated = {x["program"]: x["stated"] for x in key["reports"] if x["arm"] == a}
        stated = {p: [r for r in by[a, p] if r["mark"] != "unsure"] for p in n_stated if p in programs}
        any_rate = _rate(list(stated.values()))  # for a program none of whose stated claims were drawn
        # each program's own rate: a sheet has as many claims of a small program as of a large one
        estimate = sum(n * (_rate([stated[p]]) if stated.get(p) else any_rate) for p, n in n_stated.items())
        on = [by[a, p] for p in programs if by[a, p]]
        iv = _interval(on, _rate, seed)
        out["arms"][a] = {
            "claims": len(mine), "programs": len(on), "true": sum(map(_holds, mine)), "borderline": sum(r["borderline"] for r in mine),
            "rate": _rate([mine]), "interval": iv, "rate_if_borderline_counts": sum(bool(r["true"]) or r["borderline"]
                                                                                   for r in mine) / max(1, len(mine)),
            "marks": {m: [sum(_holds(r) for r in mine if r["mark"] == m), sum(r["mark"] == m for r in mine)]
                      for m in ("sure", "unmarked", "unsure")},
            # the claims the report lists as facts (unsure.is_fact); a key from before that has none
            "facts": [sum(_holds(r) for r in mine if r.get("fact")), sum(bool(r.get("fact")) for r in mine)],
            "stated_on_shared_tasks": sum(n_stated.values()), "true_stated_estimate": round(estimate),
            "reaches_target_rate": bool(not out["ungraded"] and len(mine) >= TARGET["claims"] and len(on) >= TARGET["programs"]
                               and iv and _rate([mine]) >= TARGET["rate"] and iv[0] >= TARGET["low"])}
    first = key["arms"][0]
    for a in key["arms"][1:]:
        def gap(ps: list[str], a: str = a) -> float:
            return _rate([by[a, p] for p in ps]) - _rate([by[first, p] for p in ps])
        out["arms"][a]["against_first"] = [gap(programs), _interval(programs, gap, seed)]
    for r in out["arms"].values():  # fewer true claims on the same tasks is a trade, not the target met
        r["says_less"] = r["true_stated_estimate"] < (1 - TARGET["loss"]) * out["arms"][first]["true_stated_estimate"]
        r["target_met"] = r["reaches_target_rate"] and not r["says_less"]
    return out


def markdown(s: dict, digest: str) -> str:
    def pct(x: float) -> str:
        return f"{100 * x:.0f}%"

    def span(iv: Any, sign: str = "") -> str:
        return "-" if iv is None else f"{100 * iv[0]:{sign}.0f} to {100 * iv[1]:{sign}.0f}"
    lines = [f"Verdicts sha256 {digest}", f"{s['programs']} programs" + (f"; {s['ungraded']} claims not graded" if s["ungraded"]
                                                                       else ""), "",
             "| arm | true as written | interval, programs resampled | against the first | sure | unmarked | unsure | "
             "facts | borderline | if borderline counts | true stated claims on the shared tasks, estimated |",
             "|---|---|---|---|---|---|---|---|---|---|---|"]
    for a, r in s["arms"].items():
        d = r.get("against_first")
        lines.append(f"| {a} | {r['true']}/{r['claims']} ({pct(r['rate'])}) | {span(r['interval'])} | "
                     + (f"{100 * d[0]:+.0f} [{span(d[1], '+')}]" if d else "") + " | "
                     + " | ".join(f"{k}/{n}" for k, n in r["marks"].values())
                     + f" | {'{}/{}'.format(*r['facts']) if r['facts'][1] else '-'}"
                     + f" | {r['borderline']} | {pct(r['rate_if_borderline_counts'])} | {r['true_stated_estimate']} |")
    met = [a for a, r in s["arms"].items() if r["target_met"]]
    less = [a for a, r in s["arms"].items() if r["reaches_target_rate"] and r["says_less"]]
    lines += ["", "Borderline claims count as false. The target (docs/ACCURACY.md) needs "
              f"{TARGET['claims']} claims of one arm on {TARGET['programs']} programs, {pct(TARGET['rate'])} true and the interval "
              f"from {pct(TARGET['low'])} up: " + (f"met by {', '.join(met)}." if met else "not met.")
              + (f" {', '.join(less)}: true enough, but over a fifth fewer true claims than the first arm on the same tasks. "
                 "That is a trade, not the target." if less else "")]
    return "\n".join(lines) + "\n"


def key_path(sheet: str) -> str:
    return (sheet[:-6] if sheet.endswith(".jsonl") else sheet) + ".key.json"


def save(sheet_path: str, sheet: list[dict], key: dict) -> str:
    from . import accuracy
    accuracy.save(sheet_path, sheet)
    with open(key_path(sheet_path), "w") as f:
        json.dump(key, f)
    return key_path(sheet_path)
