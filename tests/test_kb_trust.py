"""What a knowledge-base match may back, where its facts come from, its history, and what it must not
know (kb.py, kbhistory.py)."""

import json
import os
import shutil
import sqlite3
import subprocess

import pytest

from maid import accuracy, blind, feedback, kb, kbhistory
from maid.binary import Binary
from maid.cli import main as cli
from maid.db import connect, get_meta
from maid.evidence import EvidenceStore
from maid.inventory import inventory
from maid.names import base_name, says
from maid.tools import Tools
from maid.validator import Validator
from test_samecode import builds  # noqa: F401  a fixture

HERE = os.path.dirname(__file__)


def _at(b, name):
    return next(f for f in inventory(b) if f.name == name)


def _store(tmp_path, b, name="run.db"):
    return EvidenceStore(connect(str(tmp_path / name)), b.sha256)


def _match(tmp_path, path, lo, hi, name="run.db"):
    b = Binary(path)
    st = _store(tmp_path, b, name)
    ev = Tools(b, st).kb_match(lo, hi)
    return st, st.get(ev) if ev else None


def _claim(rec, text, kind="identity", line=1):
    return {"claim": text, "kind": kind, "confidence": "medium",
            "cites": [{"ev": rec["ev_id"], "quote": rec["text"].splitlines()[line]}]}


def _only(con, *names):
    """The knowledge base without the other entries."""
    ids = [r["id"] for r in con.execute("SELECT id, label FROM entries WHERE retired IS NULL") if r["label"] not in names]
    with kb.revision(con, "test"):
        kb.retire(con, "entries", ids)


# ------------------------------------------------------------------------------- the two grades
def test_the_same_code_is_named_and_its_twin_is_only_similar(builds, tmp_path):  # noqa: F811
    con = kb.connect(create=True)
    kb.add_binary(con, Binary(builds["one"]), "crypt", "1.0")
    full = Binary(builds["two"])
    f = _at(full, "decrypt")
    _, rec = _match(tmp_path, builds["strip"], f.lo, f.hi)
    lines = rec["text"].splitlines()
    assert lines[1] == "match decrypt from crypt 1.0 source=symbols" and not any("encrypt" in x for x in lines)
    assert rec["result"][0]["grounds"] and rec["result"][0]["names"] == ["decrypt"]

    _only(con, "encrypt")  # now only the twin is known: a sibling, never an identity
    st, rec = _match(tmp_path, builds["strip"], f.lo, f.hi, "twin.db")
    lines = rec["text"].splitlines()
    assert "no function with the same code" in lines[0] and lines[1].startswith("similar encrypt from crypt 1.0 code=")
    assert not rec["result"][0]["grounds"]
    v = Validator(st).check(_claim(rec, f"sub_{f.lo:x} is a function of crypt 1.0."))
    assert v.ok and v.claim["kind"] == "hypothesis"


def test_a_same_code_match_backs_only_the_name_it_gives(builds, tmp_path):  # noqa: F811
    kb.add_binary(kb.connect(create=True), Binary(builds["one"]), "crypt", "1.0")
    f = _at(Binary(builds["two"]), "encrypt")
    st, rec = _match(tmp_path, builds["strip"], f.lo, f.hi)
    v = Validator(st)
    assert v.check(_claim(rec, f"sub_{f.lo:x} is `encrypt` from crypt.")).claim["kind"] == "identity"
    assert v.check(_claim(rec, f"sub_{f.lo:x} is the library's key setup.")).claim["kind"] == "hypothesis"


def test_the_same_code_under_two_names_is_never_one_of_them(builds, tmp_path):  # noqa: F811
    kb.add_binary(kb.connect(create=True), Binary(builds["one"]), "crypt")
    f = _at(Binary(builds["two"]), "count_a")
    st, rec = _match(tmp_path, builds["strip"], f.lo, f.hi)
    assert {m["label"] for m in rec["result"]} == {"count_a", "count_b"}
    v = Validator(st)
    assert v.check(_claim(rec, f"sub_{f.lo:x} is count_a.")).claim["kind"] == "hypothesis"
    both = _claim(rec, f"sub_{f.lo:x} is the same code as `count_a` and `count_b`.")
    both["cites"].append({"ev": rec["ev_id"], "quote": rec["text"].splitlines()[2]})
    assert v.check(both).claim["kind"] == "identity"


def test_the_rules_word_a_match_as_what_was_checked(builds, tmp_path):  # noqa: F811
    con = kb.connect(create=True)
    kb.add_binary(con, Binary(builds["one"]), "crypt", "1.0")
    _only(con, "encrypt")
    out = tmp_path / "out"
    assert cli(["run", builds["strip"], "--out", str(out), "--quiet"]) == 0
    run = connect(str(out / "maid.db"))
    claims = {json.loads(r[0])["claim"]["claim"]: json.loads(r[0])["claim"]["kind"]
              for r in run.execute("SELECT body FROM thread WHERE kind = 'claim'")}
    full = Binary(builds["two"])
    named = lambda n: f"sub_{_at(full, n).lo:x}"  # noqa: E731
    assert claims[f"{named('encrypt')} is the same code as `encrypt` from crypt 1.0 in the knowledge base."] == "identity"
    assert claims[f"{named('decrypt')} may be a version of `encrypt` from crypt 1.0: the knowledge base holds similar code, "
                  "not the same code."] == "hypothesis"
    md = open(out / "report.md").read()
    assert "## Knowledge base" in md and "are the same code as a known one" in md
    assert json.loads(get_meta(run, "kb"))[-1]["rev"] == kb.head(con)[0]


def test_a_name_the_file_itself_contradicts_backs_nothing(builds, tmp_path):  # noqa: F811
    con = kb.connect(create=True)
    b = Binary(builds["one"])
    f = _at(b, "say_open")
    with kb.revision(con, "test", sha256=b.sha256):
        kb.add(con, "md5_update", kb.describe(b, f.lo, f.hi), "liar", None, "symbols", {"sha256": "0" * 64, "addr": "0x1"})
    st, rec = _match(tmp_path, builds["two"], _at(Binary(builds["two"]), "say_open").lo, _at(Binary(builds["two"]), "say_open").hi)
    assert "conflict: this file's own symbol for the function is say_open" in rec["text"].splitlines()
    v = Validator(st).check(_claim(rec, "say_open is md5_update from liar."))
    assert v.claim["kind"] == "hypothesis"
    from maid.report import known_code
    st.con.execute("INSERT INTO meta(k, v) VALUES('kb', ?)", (json.dumps([{"rev": 1, "digest": "d", "entries": 1}]),))
    assert [c["name"] for c in known_code(st.con)["conflicts"]] == ["md5_update"]


def test_signature_constants_contradict_a_wrong_name(tmp_path):
    if shutil.which("gcc") is None:
        pytest.skip("gcc not available")
    exe = str(tmp_path / "crypto")
    subprocess.run(["gcc", "-O1", "-o", exe, os.path.join(HERE, "fixtures", "crypto.c")], check=True)
    b = Binary(exe)
    f = next(f for f in inventory(b) if any(r.name == "AES_SBOX" for r in kbhistory.signatures(b, f.lo, f.hi)))
    assert kbhistory.contradictions(b, f.lo, f.hi, [base_name(f.name), "aes_encrypt"]) == []
    [why] = [w for w in kbhistory.contradictions(b, f.lo, f.hi, ["md5_transform"]) if "signature" in w]
    assert "AES" in why


def test_an_entry_with_no_origin_backs_nothing(builds):  # noqa: F811
    con = kb.connect(create=True)
    b = Binary(builds["one"])
    f = _at(b, "encrypt")
    d = kb.describe(b, f.lo, f.hi)
    with pytest.raises(ValueError, match="kb.revision"):
        kb.add(con, "encrypt", d, "x", None, "symbols", {"sha256": b.sha256, "addr": hex(f.lo)})
    with kb.revision(con, "test"):
        kb.add(con, "encrypt", d, "x", None, "symbols", {})
    [m] = kb.lookup(con, d)[0]
    assert m["grade"] == "same" and not m["grounds"]
    with kb.revision(con, "test"):
        kb.add(con, "encrypt", d, "y", None, "symbols", {"sha256": b.sha256, "addr": hex(f.lo)})
    [m] = kb.lookup(con, d)[0]
    assert m["grounds"] and m["from"] == ["x", "y"] and m["origin"]["maid"] and m["origin"]["checks"].startswith("code:")


def test_two_versions_with_the_same_code_are_both_named(builds):  # noqa: F811
    con = kb.connect(create=True)
    kb.add_binary(con, Binary(builds["one"]), "crypt", "1.0")
    kb.add_binary(con, Binary(builds["two"]), "crypt", "1.1")
    b = Binary(builds["strip"])
    f = _at(Binary(builds["two"]), "decrypt")
    [m] = kb.lookup(con, kb.describe(b, f.lo, f.hi))[0]
    assert m["from"] == ["crypt 1.0", "crypt 1.1"]  # which version it is, the code cannot say


# ------------------------------------------------------------------------------ analyst verdicts
def test_wrong_for_the_twin_does_not_refuse_the_real_one(builds):  # noqa: F811
    con = kb.connect(create=True)
    b = Binary(builds["one"])
    kb.add_binary(con, b, "crypt")
    d = {n: kb.describe(b, _at(b, n).lo, _at(b, n).hi) for n in ("set2key", "set3key")}
    with kb.revision(con, "feedback"):
        kb.add_verdict(con, d["set2key"], "wrong", "this function is `set3key`", "", ["set3key"], {})
    assert [m["label"] for m in kb.lookup(con, d["set3key"])[0]] == ["set3key"]
    assert [m["label"] for m in kb.lookup(con, d["set2key"])[0]] == ["set2key"]
    _only(con, "set3key")
    assert kb.lookup(con, d["set2key"])[0] == []  # and the lead the analyst refused is gone


def test_a_claim_marked_wrong_is_not_made_again_on_the_same_code(builds, tmp_path):  # noqa: F811
    con = kb.connect(create=True)
    a, b = Binary(builds["one"]), Binary(builds["strip"])
    f, g = _at(a, "encrypt"), _at(Binary(builds["two"]), "encrypt")
    with kb.revision(con, "feedback"):
        kb.add_verdict(con, kb.describe(a, f.lo, f.hi), "wrong", "this function deletes files", "", [], {"sha256": a.sha256})
    from maid.agent import TaskContext, _gate
    st = _store(tmp_path, b)
    ev = Tools(b, st).kb_match(g.lo, g.hi)
    ctx = TaskContext({"payload": {"name": f"sub_{g.lo:x}"}}, "", st, None, [ev], [])
    said = {"claim": f"`sub_{g.lo:x}` deletes files", "kind": "behavior", "cites": []}
    assert "analyst marked" in _gate(ctx, said)
    assert not _gate(ctx, dict(said, claim=f"`sub_{g.lo:x}` writes one byte"))
    with kb.revision(con, "feedback"):  # their latest word counts
        kb.add_verdict(con, kb.describe(a, f.lo, f.hi), "right", "this function deletes files", "", [], {"sha256": a.sha256})
    ctx.evidence = [Tools(b, st).kb_match(g.lo, g.hi)]
    assert not _gate(ctx, said)


# ------------------------------------------------------------------------------------- learning
@pytest.fixture
def crypto(tmp_path):
    if shutil.which("gcc") is None:
        pytest.skip("gcc not available")
    exe = str(tmp_path / "crypto")
    subprocess.run(["gcc", "-O1", "-o", exe, os.path.join(HERE, "fixtures", "crypto.c")], check=True)
    out = str(tmp_path / "crypto-out")
    assert cli(["run", exe, "--out", out, "--quiet"]) == 0
    return exe, os.path.join(out, "maid.db")


def test_a_learned_fact_carries_its_origin_and_never_names(crypto):
    exe, db = crypto
    run, b, con = connect(db), Binary(exe), kb.connect(create=True)
    got = kbhistory.learn(con, run, b)
    assert got["learned"] == 2 and got["not kept"] == got["not found again"] == 0
    assert got["about this file only"] == 1  # the claim that spells out a constant, which could be an address
    r = con.execute("SELECT * FROM entries ORDER BY id").fetchone()
    o = kb.origin(con, r)
    assert o["by"] == "kb learn" and o["sha256"] == b.sha256 and o["run"]["models"]["author"] == "heuristic"
    assert o["run"]["code"]["checks"] == o["checks"] and o["evidence"] and o["note"] and o["note_hash"] and o["claim"]
    lo, hi = next((f.lo, f.hi) for f in inventory(b) if hex(f.lo) == o["addr"])
    [m] = [m for m in kb.lookup(con, kb.describe(b, lo, hi))[0] if m["label"] == r["label"]]
    assert m["grade"] == "same" and not m["grounds"]
    assert kbhistory.learn(con, run, b)["learned"] == 0  # known by now
    assert kb.head(con)[0] == 1  # so no new revision


def test_learning_does_not_confirm_itself(builds, tmp_path):  # noqa: F811
    con = kb.connect(create=True)
    kb.add_binary(con, Binary(builds["one"]), "crypt")
    _only(con, "set2key", "set3key", "encrypt", "decrypt", "say_open", "say_read")  # too few for a library task
    out = tmp_path / "out"
    assert cli(["run", builds["strip"], "--out", str(out), "--quiet"]) == 0
    got = kbhistory.learn(con, connect(str(out / "maid.db")), Binary(builds["strip"]))
    assert got["learned"] == 0 and got["from the knowledge base"] == 6


def test_a_claim_the_analyst_refused_is_not_learned(crypto, monkeypatch):
    exe, db = crypto
    run = connect(db)
    c = next(c for c in feedback.claims(run) if c["claim"]["kind"] == "identity" and c["task_kind"] == "func")
    monkeypatch.setattr(feedback, "grades", lambda con: {(c["task"], c["claim"]["claim"]): (False, "no")})
    got = kbhistory.learn(kb.connect(create=True), run, Binary(exe))
    assert got["not kept"] == 1


def test_learning_flags_a_conflict_with_what_is_stored(crypto):
    exe, db = crypto
    b, con = Binary(exe), kb.connect(create=True)
    f = next(f for f in inventory(b) if any(r.name == "AES_SBOX" for r in kbhistory.signatures(b, f.lo, f.hi)))
    with kb.revision(con, "test", sha256=b.sha256):
        kb.add(con, "md5_block", kb.describe(b, f.lo, f.hi), "liar", None, "symbols", {"sha256": b.sha256, "addr": hex(f.lo)})
    assert kbhistory.learn(con, connect(db), b)["conflict"] == 1


# --------------------------------------------------------------------------------------- history
def test_revisions_undo_and_verify(builds):  # noqa: F811
    con = kb.connect(create=True)
    b = Binary(builds["one"])
    f = _at(b, "encrypt")
    d = kb.describe(b, f.lo, f.hi)
    kb.add_binary(con, b, "crypt", "1.0")
    n = con.execute("SELECT COUNT(*) FROM entries").fetchone()[0]
    first = kb.head(con)
    assert first[0] == 1 and kbhistory.verify(con) == []
    kb.add_binary(con, b, "crypt", "1.0")
    assert kb.head(con) == first  # nothing new, no new revision
    assert kbhistory.forget(con, b.sha256[:10]) == n and kb.lookup(con, d)[0] == []
    assert kb.lookup(con, d, at=1)[0][0]["label"] == "encrypt"  # the past still reads as it did
    assert kbhistory.undo(con, 2) == (0, n, 0) and kb.lookup(con, d)[0][0]["grounds"]
    assert kbhistory.undo(con, 1) == (0, 0, 0)  # its facts are retired already
    assert kbhistory.undo(con, 3) == (n, 0, 0) and kb.lookup(con, d)[0] == []
    kb.add_binary(con, b, "crypt", "1.0")  # and can be added again
    assert kb.lookup(con, d)[0] and kbhistory.verify(con) == []
    assert len(list(kbhistory.log(con))) == kb.head(con)[0] == 5
    con.execute("UPDATE entries SET label = 'evil' WHERE label = 'encrypt'")
    con.commit()
    assert any("revision 1" in x for x in kbhistory.verify(con))
    with pytest.raises(ValueError, match="no revision 99"):
        kbhistory.undo(con, 99)
    with pytest.raises(ValueError, match="sha256"):
        kbhistory.forget(con, "zz")


def test_a_failed_change_leaves_nothing(builds):  # noqa: F811
    con = kb.connect(create=True)
    b = Binary(builds["one"])
    f = _at(b, "encrypt")
    with pytest.raises(RuntimeError):
        with kb.revision(con, "test"):
            kb.add(con, "encrypt", kb.describe(b, f.lo, f.hi), "x", None, "symbols", {})
            raise RuntimeError
    assert kb.head(con) == (0, "") and con.execute("SELECT COUNT(*) FROM entries").fetchone()[0] == 0


def test_a_run_reads_one_revision_to_the_end(builds, tmp_path):  # noqa: F811
    con = kb.connect(create=True)
    kb.add_binary(con, Binary(builds["one"]), "crypt", "1.0")
    b = Binary(builds["strip"])
    f = _at(Binary(builds["two"]), "encrypt")
    st = _store(tmp_path, b)
    kb.pin(st.con, b)
    kbhistory.forget(con, Binary(builds["one"]).sha256)
    rec = st.get(Tools(b, st).kb_match(f.lo, f.hi))
    assert rec["args"]["kb"] == "r1" and "match encrypt from crypt 1.0" in rec["text"]
    kb.pin(st.con, b)
    assert [p["rev"] for p in json.loads(get_meta(st.con, "kb"))] == [1]  # a resumed run goes on with it
    os.remove(kb.path())
    kb.connect(create=True).close()
    kb.pin(st.con, b)  # another file by now: the run says so
    assert [p["rev"] for p in json.loads(get_meta(st.con, "kb"))] == [1, 0]


def test_an_older_knowledge_base_is_adopted_and_only_leads(builds, monkeypatch):  # noqa: F811
    con = kb.connect(create=True)
    b = Binary(builds["one"])
    kb.add_binary(con, b, "crypt", "1.0")
    con.close()
    raw = sqlite3.connect(kb.path())  # as a maid without revisions wrote it
    for t in ("entries", "analyst"):
        raw.execute(f"DROP INDEX {t}_rev")
        for c in ("digest", "sure", "rev", "retired"):
            raw.execute(f"ALTER TABLE {t} DROP COLUMN {c}")
    raw.executescript("DROP TABLE revisions; DROP TABLE holdout")
    raw.commit()
    raw.close()
    before = open(kb.path(), "rb").read()
    f = _at(b, "encrypt")
    d = kb.describe(b, f.lo, f.hi)
    with monkeypatch.context() as m:
        m.setattr(kb.os, "access", lambda *a: False)
        ro = kb.connect()  # an analysis may only read it
        assert kb.lookup(ro, d)[0][0]["grade"] == "similar"
    assert open(kb.path(), "rb").read() == before
    con = kb.connect()
    assert "adopt" in next(kbhistory.log(con)) and kbhistory.verify(con) == []
    assert kb.head(con) == kb.head(ro)  # the copy in memory is the same revision
    m = kb.lookup(con, d)[0][0]
    assert m["grade"] == "similar" and not m["grounds"]
    kb.add_binary(con, b, "crypt", "1.0")  # the same build again replaces them
    assert con.execute("SELECT COUNT(*) FROM entries WHERE retired IS NULL AND digest IS NULL").fetchone()[0] == 0
    assert kb.lookup(con, d)[0][0]["grounds"]


def test_digests_of_another_form_are_replaced(builds, monkeypatch, capsys):  # noqa: F811
    from maid import samecode
    con = kb.connect(create=True)
    with monkeypatch.context() as m:
        m.setattr(samecode, "FORM", "same0:")  # what a maid with another digest stored
        kb.add_binary(con, Binary(builds["one"]), "crypt")
    b = Binary(builds["one"])
    d = kb.describe(b, _at(b, "encrypt").lo, _at(b, "encrypt").hi)
    assert kb.lookup(con, d)[0][0]["grade"] == "similar"
    assert cli(["kb", "stats"]) == 0 and "can only be similar" in capsys.readouterr().out
    kb.add_binary(con, b, "crypt")
    assert kb.lookup(con, d)[0][0]["grounds"]
    assert cli(["kb", "stats"]) == 0 and "can only be similar" not in capsys.readouterr().out


def test_conflicts_are_listed(builds, capsys):  # noqa: F811
    con = kb.connect(create=True)
    b = Binary(builds["one"])
    kb.add_binary(con, b, "crypt")
    f = _at(b, "encrypt")
    d = kb.describe(b, f.lo, f.hi)
    with kb.revision(con, "feedback"):
        kb.add_verdict(con, d, "right", "this function adds", "", [], {"n": 1})
        kb.add_verdict(con, d, "wrong", "this function adds", "", ["encrypt"], {"n": 2})
    assert cli(["kb", "conflicts"]) == 0
    out = capsys.readouterr().out
    assert "count_a (crypt); count_b (crypt)" in out and "marked right, then wrong: this function adds" in out
    assert "is encrypt by an entry, which the analyst marked wrong" in out


def test_the_history_commands(builds, capsys):  # noqa: F811
    one = builds["one"]
    assert cli(["kb", "log"]) == 0 and "no knowledge base" in capsys.readouterr().out
    assert cli(["kb", "add", one, "--library", "crypt"]) == 0
    assert cli(["kb", "log"]) == 0 and "kb add" in capsys.readouterr().out
    assert cli(["kb", "verify"]) == 0 and cli(["kb", "stats"]) == 0
    assert "revision 1" in capsys.readouterr().out
    assert cli(["kb", "undo", "r1"]) == 0 and "now at revision 2" in capsys.readouterr().out
    assert cli(["kb", "undo", "x"]) == 2 and cli(["kb", "forget", "12"]) == 2 and cli(["kb", "add", one]) == 2
    os.environ["MAID_KB"] = "off"
    assert cli(["kb", "add", one, "--library", "crypt"]) == 2 and "turned off" in capsys.readouterr().err
    assert cli(["kb", "stats"]) == 0


# ------------------------------------------------------------------- kept apart from evaluation
def test_a_held_out_program_teaches_nothing(builds, tmp_path, capsys, monkeypatch):  # noqa: F811
    con = kb.connect(create=True)
    kb.add_binary(con, Binary(builds["two"]), "crypt")  # what is known of it already
    assert cli(["kb", "holdout", builds["strip"]]) == 0
    assert "facts about it retired" in capsys.readouterr().out
    assert con.execute("SELECT COUNT(*) FROM entries WHERE retired IS NULL").fetchone()[0] == 0
    for path in (builds["strip"], builds["two"]):  # the file itself, and another build of it
        assert cli(["kb", "add", path, "--library", "crypt"]) == 2
        assert "held out" in capsys.readouterr().err
    from maid import authority
    monkeypatch.setattr(authority, "confirm_on_terminal", lambda *a, **k: True)
    out = str(tmp_path / "out")
    assert cli(["run", builds["strip"], "--out", out, "--quiet"]) == 0
    db = os.path.join(out, "maid.db")
    c = next(c for c in feedback.claims(connect(db)) if c["task_kind"] == "func" and c["hi"] - c["lo"] > 60)
    assert cli(["feedback", "mark", c["id"], "wrong", "--db", db]) == 0  # graded, and not learned
    assert "held out to test maid with" in capsys.readouterr().out
    assert con.execute("SELECT COUNT(*) FROM analyst").fetchone()[0] == 0


def test_an_evaluation_reads_no_knowledge_base_unless_told(elf_pair, tmp_path, capsys):
    full, stripped = elf_pair
    kb.add_binary(kb.connect(create=True), Binary(full), "sample")
    known = kb.path()
    assert cli(["eval", stripped, full, "--out", str(tmp_path / "e")]) == 0
    assert "without the knowledge base" in capsys.readouterr().err
    con = connect(str(tmp_path / "e" / "maid.db"))
    assert json.loads(get_meta(con, "kb")) == [{"off": True}]
    assert not con.execute("SELECT 1 FROM evidence WHERE tool = 'kb.match'").fetchone()
    # named, but it holds this very program: the score would measure what it was told
    assert cli(["eval", stripped, full, "--out", str(tmp_path / "e2"), "--kb", known]) == 2
    assert "of the program's" in capsys.readouterr().err
    assert cli(["eval", stripped, full, "--out", str(tmp_path / "e3"), "--kb", str(tmp_path / "none")]) == 2


def test_claims_the_knowledge_base_helped_with_are_not_graded(builds, tmp_path, capsys):  # noqa: F811
    con = kb.connect(create=True)
    a = Binary(builds["one"])
    f = _at(a, "encrypt")
    with kb.revision(con, "feedback"):
        kb.add_verdict(con, kb.describe(a, f.lo, f.hi), "note", "it encrypts a block", "", [], {"sha256": a.sha256})
    out = str(tmp_path / "out")
    assert cli(["run", builds["strip"], "--out", out, "--quiet"]) == 0
    run = connect(os.path.join(out, "maid.db"))
    two = Binary(builds["two"])
    lo = _at(two, "encrypt").lo
    assert kbhistory.told(run) == (None, {lo, _at(two, "decrypt").lo})  # its twin was shown the note too
    task = run.execute("SELECT id FROM tasks WHERE kind = 'func' AND lo = ?", (lo,)).fetchone()[0]
    run.execute("UPDATE thread SET body = json_remove(body, '$.by') WHERE kind = 'claim'")  # as if a model wrote them
    assert any(c["task"] == task for c in accuracy.bank(run))
    rows = accuracy.sheet(run, 10_000)
    assert rows and not any(r["task"] == task for r in rows) and "claims left out" in capsys.readouterr().err
    run.commit()

    assert cli(["run", builds["strip"], "--out", str(tmp_path / "off"), "--quiet", "--kb", "off"]) == 0
    other = connect(str(tmp_path / "off" / "maid.db"))
    other.execute("UPDATE thread SET body = json_remove(body, '$.by') WHERE kind = 'claim'")
    sheet, _, notes = blind.make([("kb", "p", run), ("off", "p", other)], 10_000, 1)  # out of both arms
    assert sheet and not any(r["lo"] == lo for r in sheet) and any("2 tasks left out" in n for n in notes)
    from maid.db import set_meta
    set_meta(run, "kb", json.dumps([{"rev": 1, "twins": {"ab" * 32: "12 of the program's 20 functions"}}]))
    with pytest.raises(ValueError, match="12 of the program"):
        blind.make([("kb", "p", run)], 10, 1)


def test_names():
    assert base_name("inflate.constprop.0") == base_name("__inflate") == base_name("inflate@@ZLIB_1.2") == "inflate"
    assert says("this is `__inflate`", "inflate") and not says("inflateEnd", "inflate") and not says("my_inflate", "inflate")
    assert not says("computes a CRC-32", "crc32_z") and not says("is the AES encrypt routine", "aes_decrypt")


def test_a_large_program_is_compared_only_with_files_that_could_be_it(builds, monkeypatch):  # noqa: F811
    con = kb.connect(create=True)
    other = Binary(builds["two"])
    kb.add_binary(con, other, "crypt")
    monkeypatch.setattr(kbhistory, "LARGE", 5)
    b = Binary(builds["strip"])
    assert "of the program's" in kbhistory.twins(con, b)[other.sha256]
    _only(con, "encrypt", "decrypt")
    monkeypatch.setattr(kbhistory, "_digests", lambda b: pytest.fail("it reads every function of the program"))
    assert kbhistory.twins(con, b) == {}


# ------------------------------------------------------------------------------- found by a review
def test_two_files_with_the_same_code_are_forgotten_one_by_one(builds, tmp_path):  # noqa: F811
    con = kb.connect(create=True)
    again = str(tmp_path / "again")
    shutil.copy(builds["one"], again)
    with open(again, "ab") as f:
        f.write(b"another file")
    one, two = Binary(builds["one"]), Binary(again)
    n = kb.add_binary(con, one, "crypt")[0]
    assert kb.add_binary(con, two, "crypt")[0] == n and set(kbhistory.twins(con, two)) == {one.sha256, two.sha256}
    f = _at(one, "encrypt")
    d = kb.describe(one, f.lo, f.hi)
    assert kb.lookup(con, d)[0][0]["shas"] == sorted({one.sha256, two.sha256})
    kbhistory.forget(con, one.sha256)
    assert kb.lookup(con, d)[0][0]["grounds"] and kb.lookup(con, d)[0][0]["shas"] == [two.sha256]


def test_a_file_the_knowledge_base_read_is_always_told(builds, monkeypatch):  # noqa: F811
    """One fact about it is enough, with or without a digest, however large the program is."""
    con = kb.connect(create=True)
    b = Binary(builds["one"])
    monkeypatch.setattr(kb.Desc, "compared", (None, False))
    kb.add_binary(con, b, "crypt")
    _only(con, "encrypt")
    monkeypatch.setattr(kbhistory, "_far_larger", lambda b, rows: True)
    assert kbhistory.twins(con, b) == {b.sha256: "1 facts read in this very file"}


def test_undo_leaves_out_a_program_held_out_since(builds, capsys):  # noqa: F811
    con = kb.connect(create=True)
    b = Binary(builds["two"])
    n = kb.add_binary(con, b, "crypt")[0]
    kbhistory.forget(con, b.sha256)
    kbhistory.hold_out(con, Binary(builds["strip"]))  # another build of it
    assert kbhistory.undo(con, 2) == (0, 0, n)
    assert con.execute("SELECT COUNT(*) FROM entries WHERE retired IS NULL").fetchone()[0] == 0
    assert kbhistory.undo(con, 3)[0] == 1 and kbhistory.undo(con, 2) == (0, n, 0)  # no longer held out


def test_a_table_the_symbols_do_not_bound_backs_no_identity(builds, tmp_path):  # noqa: F811
    con = kb.connect(create=True)
    b, full = Binary(builds["one"]), Binary(builds["two"])
    kb.add_binary(con, b, "crypt")
    f = _at(b, "encrypt")
    d = kb.describe(full, _at(full, "encrypt").lo, _at(full, "encrypt").hi)
    assert kb.lookup(con, d)[0][0]["grade"] == "same"
    con.execute("UPDATE entries SET sure = 0")
    m = kb.lookup(con, d)[0][0]
    assert m["grade"] == "similar" and not m["grounds"]
    assert kb.lookup(con, kb.describe(b, f.lo, f.hi))[0][0]["grade"] == "same"  # the very function it was read in


def test_a_lead_backs_nothing_through_the_rules_record_or_a_note(builds, tmp_path):  # noqa: F811
    from maid import purpose
    con = kb.connect(create=True)
    kb.add_binary(con, Binary(builds["one"]), "crypt", "1.0")
    _only(con, "encrypt")
    f = _at(Binary(builds["two"]), "decrypt")
    st, rec = _match(tmp_path, builds["strip"], f.lo, f.hi)
    line = rec["text"].splitlines()[1]
    assert line.startswith("similar encrypt")
    claim = {"claim": f"sub_{f.lo:x} may be a version of `encrypt` from crypt 1.0: the knowledge base holds similar code, "
             "not the same code.", "kind": "hypothesis", "confidence": "low", "cites": [{"ev": rec["ev_id"], "quote": line}]}
    claim["cites"][0]["quote"] = line.removeprefix("similar ")  # part of the line is enough
    first = Validator(st).check(claim).claim
    note = st.put("note.write", "1", {"task": 1}, claim["claim"], first, f.lo, f.hi, derived_from=[rec["ev_id"]])
    again = Validator(st).check({"claim": f"sub_{f.lo:x} is perhaps `encrypt`.", "kind": "hypothesis", "confidence": "low",
                                 "cites": [{"ev": note, "quote": claim["claim"]}]}).claim
    second = st.put("note.write", "1", {"task": 2}, again["claim"], again, f.lo, f.hi, derived_from=[note])
    assert purpose.lead(first) and purpose.lead(again)
    assert purpose.conclusion(st.get(note)) == "" and purpose.conclusion(st.get(second)) == ""
    for ev, quote in ((rec["ev_id"], line), (note, claim["claim"]), (second, again["claim"])):
        v = Validator(st).check({"claim": f"sub_{f.lo:x} encrypts the buffer.", "kind": "behavior", "confidence": "medium",
                                 "cites": [{"ev": ev, "quote": quote}]})
        assert not v.ok or v.claim["kind"] == "hypothesis"


def test_the_rules_record_leaves_leads_out(builds, tmp_path):  # noqa: F811
    con = kb.connect(create=True)
    kb.add_binary(con, Binary(builds["one"]), "crypt", "1.0")
    _only(con, "encrypt")
    from maid.coordinator import Coordinator
    from test_sample_text import Recorder
    c = Coordinator(str(tmp_path / "r.db"), Binary(builds["strip"]), Recorder(), log=lambda *_: None, timeout=60)
    c.run()
    said = {t: [r["text"] for r in c.con.execute("SELECT text FROM evidence WHERE tool = ?", (t,))]
            for t in ("rules.proven", "note.write")}
    assert any("may be a version of `encrypt`" in t for t in said["note.write"])  # the report says it, as a guess
    assert any("is the same code as `encrypt`" in t for t in said["rules.proven"])
    assert not any("may be a version of" in t for t in said["rules.proven"])


def test_a_verdict_counts_however_many_came_after_it(builds, tmp_path):  # noqa: F811
    con = kb.connect(create=True)
    b = Binary(builds["one"])
    f = _at(b, "encrypt")
    d = kb.describe(b, f.lo, f.hi)
    with kb.revision(con, "feedback"):
        kb.add_verdict(con, d, "wrong", "this function adds numbers", "", [], {"n": 0})
        for k in range(1, 12):
            kb.add_verdict(con, d, "note", f"note {k}", "", [], {"n": k})
    full = Binary(builds["two"])
    f = _at(full, "encrypt")
    _, rec = _match(tmp_path, builds["strip"], f.lo, f.hi)
    assert sum("analyst" in ln for ln in rec["text"].splitlines()) == 8 and len(rec["result"]) == 12
    from types import SimpleNamespace
    from maid.agent import _said_wrong
    ctx = SimpleNamespace(evidence=[rec["ev_id"]], store=SimpleNamespace(get=lambda e: rec), task={"payload": {}})
    assert _said_wrong(ctx, "This function adds numbers") or _said_wrong(ctx, "this function adds numbers")


def test_verdicts_apply_with_the_knowledge_base_off(monkeypatch, capsys):
    from types import SimpleNamespace
    from maid import cli as c
    monkeypatch.setenv("MAID_KB", "off")
    monkeypatch.setattr(c, "open_binary", lambda p: SimpleNamespace(sha256="ab"))
    monkeypatch.setattr("maid.db.get_meta", lambda con, k, d=None: "ab" if k == "sha256" else __file__)
    b, con = c._feedback_kb(SimpleNamespace(binary=None, kb=None), None)
    assert b.sha256 == "ab" and con is None and "this run only" in capsys.readouterr().err


def test_a_pack_made_again_adds_nothing(builds, tmp_path):  # noqa: F811
    con = kb.connect(create=True)
    again = str(tmp_path / "again")  # a pack is compiled in a new folder each time, which some compilers write down
    shutil.copy(builds["one"], again)
    with open(again, "ab") as f:
        f.write(b"/tmp/other")
    assert kb.add_binary(con, Binary(builds["one"]), "C library", "1", code_only=True, by="kb pack")[0]
    assert kb.add_binary(con, Binary(again), "C library", "1", code_only=True, by="kb pack")[0] == 0
