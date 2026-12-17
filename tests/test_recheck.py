"""Incremental re-checking (recheck.py): verdicts keyed on the claim, its cited evidence's content,
the binary, the task and the checking code; `maid recheck` re-runs only what changed."""

import json

import pytest

from maid import recheck as rk
from maid.binary import Binary
from maid.board import Board
from maid.cli import main as cli
from maid.coordinator import Coordinator
from maid.evidence import EvidenceStore
from maid.heuristic import HeuristicModel
from maid.report import collect


@pytest.fixture
def done_run(elf_pair, tmp_path):
    b = Binary(elf_pair[1])
    db = str(tmp_path / "run.db")
    c = Coordinator(db, b, HeuristicModel(), log=lambda *_: None, timeout=120)
    assert c.run().status == "complete"
    return b, c.con, db


def kept(con):
    return {(t["id"], c["claim"]) for t in collect(con)["tasks"] for c in t["claims"]}


def test_review_fills_the_cache_so_a_rerun_checks_nothing(done_run):
    b, con, _ = done_run
    assert con.execute("SELECT count(*) FROM checks").fetchone()[0] > 0
    before = kept(con)
    s = rk.recheck(con, b)
    assert s["claims"] > 0 and s["rechecked"] == 0 and s["hits"] == s["claims"]
    assert not s["struck"] and not s["restored"] and not s["marks"]
    assert kept(con) == before


def test_new_checking_code_rechecks_every_claim_and_changes_nothing(done_run, monkeypatch):
    b, con, _ = done_run
    before = kept(con)
    monkeypatch.setattr(rk, "fingerprint", lambda: "code:another")
    s = rk.recheck(con, b)
    assert s["rechecked"] == s["claims"] > 0 and not s["struck"]
    assert rk.recheck(con, b)["rechecked"] == 0  # stored under the new code's key
    assert kept(con) == before


def _cited(con, b):
    """An evidence record a kept model claim cites, and the claims that cite it."""
    data = collect(con)
    by_ev: dict[str, list] = {}
    for t in data["tasks"]:
        for c in t["claims"]:
            for ci in c["cites"]:
                by_ev.setdefault(ci["ev"], []).append((t["id"], c["claim"]))
    store = EvidenceStore(con, b.sha256)
    ev = next(e for e, cs in sorted(by_ev.items(), key=lambda kv: len(kv[1]))
              if store.get(e)["tool"] == "disasm.range")
    return ev, set(by_ev[ev])


def test_changed_evidence_rechecks_only_its_claims_and_strikes_them(done_run):
    b, con, _ = done_run
    ev, citing = _cited(con, b)
    old = con.execute("SELECT text FROM evidence WHERE ev_id=?", (ev,)).fetchone()[0]
    con.execute("UPDATE evidence SET text=? WHERE ev_id=?", (old + "\n; edited", ev))
    s = rk.recheck(con, b)
    struck = {(x["task"], x["claim"]) for x in s["struck"]}
    assert citing <= struck  # rule 1b: the record no longer matches its ID
    assert 0 < s["rechecked"] < s["claims"]  # only what depends on the record
    now = kept(con)
    assert not (now & citing)
    t = next(t for t in collect(con)["tasks"] if t["id"] == next(iter(citing))[0])
    assert any(d.get("struck_by") == "recheck" for d in t["disputed"])

    # put the record back: the claims recheck struck are given back
    con.execute("UPDATE evidence SET text=? WHERE ev_id=?", (old, ev))
    s = rk.recheck(con, b)
    assert {(x["task"], x["claim"]) for x in s["restored"]} == struck
    assert citing <= kept(con)


def test_a_struck_claims_note_strikes_the_claims_citing_it(done_run):
    b, con, _ = done_run
    store = EvidenceStore(con, b.sha256)
    board = Board(con)
    # a done task whose note some other kept claim cites
    data = collect(con)
    notes = {}
    for t in board.tasks(state="done"):
        for ev in store.notes_for_task(t["id"]):
            notes[ev] = (t["id"], store.get(ev)["args"]["claim"])
    citer = next(((t["id"], c["claim"], ci["ev"]) for t in data["tasks"] for c in t["claims"]
                  for ci in c["cites"] if ci["ev"] in notes), None)
    if citer is None:
        pytest.skip("no claim in this run cites another task's note")
    src_task, src_claim = notes[citer[2]]
    rec = next(e for t in data["tasks"] if t["id"] == src_task for c in t["claims"] if c["claim"] == src_claim
               for e in [ci["ev"] for ci in c["cites"]])
    con.execute("UPDATE evidence SET text = text || '\n; edited' WHERE ev_id=?", (rec,))
    s = rk.recheck(con, b)
    struck = {(x["task"], x["claim"]): x["why"] for x in s["struck"]}
    assert (src_task, src_claim) in struck
    assert "note of a claim struck by recheck" in struck[(citer[0], citer[1])]


def test_dry_run_writes_nothing(done_run):
    b, con, _ = done_run
    ev, citing = _cited(con, b)
    con.execute("UPDATE evidence SET text = text || ' x' WHERE ev_id=?", (ev,))
    tables = ("thread", "checks", "meta", "evidence")
    before = [con.execute(f"SELECT count(*) FROM {t}").fetchone()[0] for t in tables]
    s = rk.recheck(con, b, dry_run=True, force=True)  # forced: the computed checks run and store records
    assert s["struck"]
    assert [con.execute(f"SELECT count(*) FROM {t}").fetchone()[0] for t in tables] == before


def test_key_follows_cited_content_and_checker(done_run):
    b, con, _ = done_run
    store = EvidenceStore(con, b.sha256)
    ev, _ = _cited(con, b)
    task = {"kind": "func", "key": "f", "lo": 1, "hi": 2}
    claim = {"claim": "x", "kind": "behavior", "cites": [{"ev": ev, "quote": "q"}]}
    a = rk.Cache(con, b.sha256, None)
    k = a.key("validator", task, claim, False, store)
    assert k == a.key("validator", task, dict(claim, check={"result": "proved"}), False, store)  # marks
    assert k != rk.Cache(con, b.sha256, object()).key("validator", task, claim, False, store)
    assert k != a.key("validator", dict(task, hi=3), claim, False, store)
    con.execute("UPDATE evidence SET derived_from='[\"ev:other\"]' WHERE ev_id=?", (ev,))
    k2 = a.key("validator", task, claim, False, store)
    assert k != k2  # provenance is a validator input (dynamic records)
    con.execute("UPDATE evidence SET text = text || ' x' WHERE ev_id=?", (ev,))
    assert k2 != a.key("validator", task, claim, False, store)


def test_a_changed_check_or_downgrade_is_recorded_and_reported(done_run, monkeypatch):
    b, con, _ = done_run
    tid, text = sorted(kept(con))[0]
    real = rk.validate

    def lower(validator, task, claim, rules, store, cache):
        ok, errors, out = real(validator, task, claim, rules, store, cache)
        if task.get("id") == tid and claim["claim"] == text:
            out = dict(out, kind="hypothesis", confidence="low", check={"by": "symbolic", "result": "unknown",
                                                                        "ev": None, "facts": ["new fact"]})
        return ok, errors, out

    monkeypatch.setattr(rk, "validate", lower)
    monkeypatch.setattr(rk, "fingerprint", lambda: "code:lowering")
    s = rk.recheck(con, b, symbolic=False)
    assert s["marks"] >= 1 and not s["struck"]
    c = next(c for t in collect(con)["tasks"] if t["id"] == tid for c in t["claims"] if c["claim"] == text)
    assert (c["kind"], c["confidence"]) == ("hypothesis", "low")
    assert c["check"]["facts"] == ["new fact"]
    assert rk.recheck(con, b, symbolic=False)["marks"] == 0  # recorded once


def test_fingerprint_covers_the_checkers_and_not_the_run_machinery():
    rk.fingerprint.cache_clear()
    fp = rk.fingerprint()
    assert fp.startswith("code:") and fp == rk.fingerprint()
    mods = rk.code_modules()
    assert {"validator", "claimcheck", "claimcheck2", "symex", "tracecheck", "verify"} <= set(mods)
    assert {"vm", "cfg"} <= set(mods)  # imported inside claimcheck's functions
    assert not {"worker", "coordinator", "tools", "report", "cli", "llm"} & set(mods)


def test_cli_recheck(done_run, capsys):
    _, _, db = done_run
    assert cli(["recheck", "--db", db]) == 0
    out = capsys.readouterr().out
    assert "0 re-checked" in out
    assert cli(["recheck", "--db", db, "--force"]) == 0
    assert " 0 re-checked" not in capsys.readouterr().out
    assert cli(["report", "--db", db, "--out", db + ".out"]) == 0
    assert json.load(open(db + ".out/report.json"))


def test_restoring_a_claim_keeps_its_judge_label(done_run):
    b, con, _ = done_run
    ev, citing = _cited(con, b)
    tid, text = sorted(citing)[0]
    board = Board(con)
    t = board.get(tid)
    board.post(tid, "test", "recheck", {"attempt": t["attempts"], "marks": {text: {"judge": "unjudged",
                                                                                 "judge_reason": "no verdict"}}})
    old = con.execute("SELECT text FROM evidence WHERE ev_id=?", (ev,)).fetchone()[0]
    con.execute("UPDATE evidence SET text=? WHERE ev_id=?", (old + " x", ev))
    rk.recheck(con, b)
    con.execute("UPDATE evidence SET text=? WHERE ev_id=?", (old, ev))
    assert (tid, text) in {(x["task"], x["claim"]) for x in rk.recheck(con, b)["restored"]}
    c = next(c for t in collect(con)["tasks"] if t["id"] == tid for c in t["claims"] if c["claim"] == text)
    assert c.get("judge") == "unjudged"
    assert rk.recheck(con, b)["marks"] == 0


def test_the_smt_backend_is_part_of_the_checker_identity(monkeypatch):
    import types

    from maid import symex

    class Checker:
        pass

    assert rk.checker_id(Checker()) == "Checker"
    fake = types.SimpleNamespace(__file__=rk.__file__)
    monkeypatch.setattr(symex, "_smt", lambda: fake)
    assert rk.checker_id(Checker()).startswith("Checker+smt:z3-")


def test_a_lowered_claims_note_is_read_lowered_by_its_citers(done_run, monkeypatch):
    b, con, _ = done_run
    store = EvidenceStore(con, b.sha256)
    data = collect(con)
    notes = {ev: (t["id"], store.get(ev)["args"]["claim"]) for t in Board(con).tasks(state="done")
             for ev in store.notes_for_task(t["id"])}
    citer = next(((t["id"], c["claim"], ci["ev"]) for t in data["tasks"] for c in t["claims"]
                  for ci in c["cites"] if ci["ev"] in notes), None)
    if citer is None:
        pytest.skip("no claim in this run cites another task's note")
    src = notes[citer[2]]
    real, seen = rk.validate, []

    def lower(validator, task, claim, rules, st, cache):
        ok, errors, out = real(validator, task, claim, rules, st, cache)
        if (task.get("id"), claim["claim"]) == src:
            out = dict(out, kind="hypothesis", confidence="low")
        if (task.get("id"), claim["claim"]) == citer[:2]:
            seen.append(st.get(citer[2])["result"].get("kind"))
        return ok, errors, out

    monkeypatch.setattr(rk, "validate", lower)
    rk.recheck(con, b, symbolic=False)
    assert seen[-1] == "hypothesis"  # the citer was checked again against the lowered note
