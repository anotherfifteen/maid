import json
import os
import shutil

import pytest

from maid import blind, cli
from maid.db import connect

BANK = os.path.join(os.path.dirname(__file__), "..", "bench", "accuracy")


@pytest.fixture
def runs(tmp_path):
    """Two arms of one program; the second did not finish the last 20 functions."""
    out = []
    for arm in ("old", "new"):
        d = tmp_path / "runs" / arm / "combo"
        os.makedirs(d)
        for end in ("", "-wal", "-shm"):
            src = os.path.join(BANK, "combo-9b-20261209-size.db" + end)
            if os.path.exists(src):
                shutil.copy(src, str(d / "maid.db") + end)
        out.append(str(d / "maid.db"))
    con = connect(out[1])
    con.execute("UPDATE tasks SET state = 'ready' WHERE id IN (SELECT id FROM tasks WHERE kind = 'func' AND state = 'done' "
                "ORDER BY id DESC LIMIT 20)")
    con.close()
    return out


def sheet(tmp_path, runs, *more):
    out = str(tmp_path / "g" / "sheet.jsonl")
    os.makedirs(os.path.dirname(out), exist_ok=True)
    assert cli.main(["--max-memory", "0", "accuracy", "sheet", "--blind", "--runs", *runs, "--out", out, "--size", "30", *more]) == 0
    with open(out) as f:
        rows = [json.loads(x) for x in f]
    with open(blind.key_path(out)) as f:
        return out, rows, json.load(f)


def test_a_blind_sheet_says_nothing_of_the_run_or_the_mark(tmp_path, runs, capsys):
    out, rows, key = sheet(tmp_path, runs)
    assert len(rows) == 60 and {k for r in rows for k in r} == {"id", "program", "func", "lo", "claim", "true", "borderline", "why"}
    assert all(r["true"] is None for r in rows)
    text = open(out).read()
    assert not any(w in text for w in ('"arm"', '"mark"', "unsure", "kept", "struck"))
    assert [key["claims"][r["id"]]["claim"]["claim"] for r in rows] == [r["claim"] for r in rows]
    arms = [key["claims"][r["id"]]["arm"] for r in rows]
    assert arms.count("old") == arms.count("new") == 30 and arms != sorted(arms) and arms != sorted(arms, reverse=True)


def test_claims_come_from_tasks_every_arm_finished(tmp_path, runs, capsys):
    _, _, key = sheet(tmp_path, runs, "--size", "1000")
    con = connect(runs[1])
    done = {r["id"] for r in con.execute("SELECT id FROM tasks WHERE state = 'done'")}
    assert key["claims"] and all(c["task"] in done for c in key["claims"].values())
    assert "20 of" in capsys.readouterr().err


def test_the_same_words_about_two_functions_are_two_claims(monkeypatch):
    c = {"claim": "It returns 0.", "kind": "behavior", "cites": []}
    task = {"kind": "func", "state": "done", "key": "k", "disputed": []}
    monkeypatch.setattr("maid.report.collect", lambda con: {"tasks": [
        {**task, "id": 1, "lo": 1, "hi": 2, "name": "a", "claims": [c, c]},
        {**task, "id": 2, "lo": 3, "hi": 4, "name": "b", "claims": [dict(c, unsure="why")]}]})
    assert [(r["func"], r["mark"]) for r in blind.claims_of(None)[0]] == [("a", "unmarked"), ("b", "unsure")]


def test_only_what_the_report_strikes_out_is_left_out(monkeypatch):
    c = {"kind": "behavior", "cites": []}
    gone = [dict(c, claim="judge"), dict(c, claim="code", check={"by": "symbolic", "result": "refuted"}),
            dict(c, claim="critic", struck_by="critic"), dict(c, claim="unknown", check={"by": "symbolic", "result": "unknown"})]
    task = {"id": 1, "kind": "func", "state": "done", "key": "k", "lo": 1, "hi": 2, "name": "a", "claims": [], "disputed": gone}
    monkeypatch.setattr("maid.report.collect", lambda con: {"tasks": [task]})
    assert [(r["claim"]["claim"], r["mark"]) for r in blind.claims_of(None)[0]] == [("judge", "unsure"), ("unknown", "unsure")]


def test_what_a_report_says_is_counted_on_the_tasks_every_arm_finished(runs):
    _, key, _ = blind.make([(a, "p", connect(db)) for a, db in zip(("old", "new"), runs)], 30, 1)
    old, new = key["reports"]
    assert old["stated"] == new["stated"] == new["stated_anywhere"] < old["stated_anywhere"]


def test_a_program_one_arm_lacks_is_left_out(tmp_path, runs):
    con = connect(runs[0])
    s, key, notes = blind.make([("old", "a", con), ("new", "a", connect(runs[1])), ("old", "b", con)], 5, 1)
    assert {r["program"] for r in s} == {"a"} and notes[-1] == "b: left out, no run in new"


def test_score_joins_the_key_and_counts_borderline_as_false(tmp_path, runs, capsys):
    out, rows, key = sheet(tmp_path, runs)
    for n, r in enumerate(rows):
        r["true"], r["borderline"] = key["claims"][r["id"]]["arm"] == "new", n < 6
    with open(out, "w") as f:
        f.writelines(json.dumps(r) + "\n" for r in rows)
    capsys.readouterr()
    assert cli.main(["--max-memory", "0", "accuracy", "score", out, "--key", blind.key_path(out), "--json"]) == 0
    s = json.loads(capsys.readouterr().out)
    close = sum(key["claims"][r["id"]]["arm"] == "new" for r in rows[:6])
    assert s["arms"]["old"]["true"] == 0 and s["arms"]["new"]["true"] == 30 - close
    assert s["arms"]["new"]["rate_if_borderline_counts"] == 1.0 and not s["arms"]["new"]["target_met"]
    assert s["arms"]["new"]["against_first"][0] == pytest.approx((30 - close) / 30) and len(s["verdicts_sha256"]) == 64
    assert cli.main(["--max-memory", "0", "accuracy", "score", out, "--key", blind.key_path(out)]) == 0
    assert "Borderline claims count as false" in capsys.readouterr().out


def _graded(rate, programs, each):
    key = {"arms": ["x"], "reports": [{"arm": "x", "program": f"p{p}", "stated": 50} for p in range(programs)], "claims": {}}
    for i in range(programs * each):
        key["claims"][f"g{i}"] = {"arm": "x", "program": f"p{i % programs}", "func": "f", "mark": "unmarked"}
    n = programs * each
    return [{**key["claims"][f"g{i}"], "true": i >= round(n * (1 - rate)), "borderline": False} for i in range(n)], key


def test_the_target_needs_the_rate_its_lower_end_and_enough_programs():
    met = {k: blind.score(*_graded(*k))["arms"]["x"]["target_met"] for k in
           [(0.92, 25, 12), (0.89, 25, 12), (0.92, 10, 30), (0.95, 25, 11)]}
    assert met == {(0.92, 25, 12): True, (0.89, 25, 12): False, (0.92, 10, 30): False, (0.95, 25, 11): False}


def test_each_arm_needs_its_own_programs_and_every_verdict():
    rows, key = _graded(1.0, 10, 30)
    other, _ = _graded(1.0, 30, 1)
    both = {"arms": ["x", "y"], "reports": key["reports"], "claims": dict(enumerate(rows + other))}
    s = blind.score(rows + [dict(r, arm="y") for r in other], both)
    assert s["programs"] == 30 and s["arms"]["x"]["programs"] == 10 and not s["arms"]["x"]["target_met"]
    rows, key = _graded(0.95, 26, 12)
    assert blind.score(rows, key)["arms"]["x"]["target_met"] and not blind.score(rows[1:], key)["arms"]["x"]["target_met"]


def test_the_reports_true_claims_are_estimated_program_by_program():
    rows, key = _graded(0.5, 2, 12)
    for r in rows:
        r["true"] = r["program"] == "p0"
    key["reports"] = [{"arm": "x", "program": "p0", "stated": 1000}, {"arm": "x", "program": "p1", "stated": 12}]
    assert blind.score(rows, key)["arms"]["x"]["true_stated_estimate"] == 1000


def test_a_truer_arm_that_says_much_less_does_not_meet_the_target():
    rows, key = _graded(1.0, 25, 12)
    arms = [dict(r, arm=a) for a in ("base", "short") for r in rows]
    both = {"arms": ["base", "short"], "claims": dict(enumerate(arms)),
            "reports": [dict(x, arm=a, stated=n) for a, n in (("base", 100), ("short", 50)) for x in key["reports"]]}
    s = blind.score(arms, both)["arms"]
    assert s["base"]["target_met"] and s["short"]["reaches_target_rate"] and not s["short"]["target_met"]
    text = blind.markdown(blind.score(arms, both), "0")
    assert "met by base." in text and "short: true enough" in text


def test_a_key_of_another_sheet_is_refused(tmp_path, runs):
    _, rows, key = sheet(tmp_path, runs)
    with pytest.raises(ValueError, match="same claims"):
        blind.join(rows[1:], key)
    _, other, _ = sheet(tmp_path, runs, "--seed", "2")
    assert [r["id"] for r in other] == [r["id"] for r in rows]
    with pytest.raises(ValueError, match="same claims"):
        blind.join(other, key)
    with pytest.raises(ValueError, match="graded"):
        blind.join(rows, key)
