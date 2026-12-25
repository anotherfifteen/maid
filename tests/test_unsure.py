"""unsure.py: which claims maid states and which it only reports as unsure, and the report's marks."""

from maid import report, unsure

LONG = "sub_1000 " + " ".join(["reads"] * unsure.MAX_WORDS)  # MAX_WORDS + 1 words


MODEL = "Qwen3.5-9B-Q4_K_M.gguf"


def _c(text="sub_1000 returns 1.", **kw):
    if "sure" in kw:
        kw.setdefault("sure_by", MODEL)
    return {"claim": text, "kind": "behavior", "confidence": "high", "cites": [], "by": "model", **kw}


def test_reason():
    assert unsure.reason(_c()) is None
    assert unsure.reason(_c(" ".join(LONG.split()[:-1]))) is None  # exactly MAX_WORDS
    assert "26 words" in unsure.reason(_c(LONG))
    assert "no verdict" in unsure.reason(_c(judge="unjudged"))


def test_facts_proofs_and_the_analyst_are_never_unsure():
    assert unsure.reason(_c(LONG, by="rules")) is None
    assert unsure.reason(_c(LONG, check={"result": "proved"})) is None
    assert unsure.reason(_c(LONG, check={"result": "unknown"})) is not None
    assert unsure.reason(_c(LONG, analyst="right", judge="unjudged")) is None


def _data(claims, disputed=()):
    return {"binary": {"path": "a.out"}, "tasks": [{"id": 1, "kind": "func", "key": "sub_1000", "state": "done", "name": "sub_1000", "lo": 0x1000,
                       "hi": 0x1010, "grade": "explained", "claims": list(claims), "disputed": list(disputed)}],
            "usage": {}, "knowledge": {}}


def test_the_report_counts_unsure_claims_and_says_why():
    long = _c(LONG)
    long["unsure"] = unsure.reason(long)
    gone = _c("sub_1000 is a parser.", struck_by="judge", judge_reason="nothing parses")
    refuted = _c("sub_1000 returns 2.", check={"result": "refuted"}, struck_by="symbolic", judge_reason="returns 1")
    data = _data([_c(), long, _c("sub_1000 has 3 calls.", by="rules")], [gone, refuted])
    lines = "\n".join(report._model_lines(data))
    assert "unsure of 2 of the model's 3 claims" in lines
    text = report.model_only(data)
    assert "**unsure**: it says many things at once" in text
    assert "**unsure**, judge disputes: nothing parses" in text
    assert "~~sub_1000 returns 2.~~" in text
    assert "unsure" not in "\n".join(report._model_lines(_data([_c()])))


def test_sure_needs_a_high_score_and_no_doubt():
    assert unsure.is_sure(_c(sure=unsure.SURE)) and unsure.is_sure(_c(LONG, sure=0.99))
    assert not unsure.is_sure(_c(sure=0.84)) and not unsure.is_sure(_c())
    assert not unsure.is_sure(_c(sure=0.99, by="rules"))
    assert not unsure.is_sure(_c(sure=0.99, judge="unjudged"))
    assert not unsure.is_sure(_c(sure=0.99, analyst="wrong"))
    assert not unsure.is_sure(_c(sure=0.99, swayed=True))


def test_the_sure_cut_is_for_the_model_it_was_measured_on():
    for by in (MODEL, "Qwen_Qwen3.5-9B-Q4_K_M.gguf", "qwen3.5-9b-q4_k_m.gguf"):
        assert unsure.is_sure(_c(sure=0.9, sure_by=by)), by
    for by in ("Qwen3.5-4B-Q4_K_M.gguf", "qwen3.5-9b-maid-Q4_K_M.gguf", "Qwen3.5-9B-Q8_0.gguf", "qwen3.5-9b", "", None):
        assert not unsure.is_sure(_c(sure=0.9, sure_by=by)), by
    lines = "\n".join(report._model_lines(_data([_c(sure=0.9, sure_by="Qwen3.5-4B-Q4_K_M.gguf"), _c(sure=0.7, sure_by="x")])))
    assert "1 claim scored 0.85 or more by Qwen3.5-4B" in lines and "**sure of" not in lines
    assert "program's own text may have moved" in "\n".join(report._model_lines(_data([_c(sure=0.9, swayed=True)])))


def test_a_run_from_before_the_scores_named_their_model(tmp_path):
    import json

    from maid.db import connect, set_meta
    con = connect(str(tmp_path / "a.db"))
    assert report._scorer(con) == ""
    author = {"server": {"model_path": "/home/u/models/" + MODEL}}
    set_meta(con, "model_pin", json.dumps({"author": author}))
    assert report._scorer(con) == MODEL
    set_meta(con, "model_pin", json.dumps({"author": author, "judge": {"models": [author, author]}}))
    assert report._scorer(con) == ""  # one of two, and the run does not say which


def test_the_report_marks_and_counts_sure_claims():
    data = _data([_c(sure=0.9, is_sure=True), _c("sub_1000 adds 2.", sure=0.75)])
    assert "sure of 1 of the model's 2 claims" in "\n".join(report._model_lines(data))
    text = report.model_only(data)
    assert text.count("**sure**") == 1 and "**unsure**" not in text
    summary = "\n".join(report._summary(dict(data, tasks=[dict(data["tasks"][0], claims=[
        _c("sub_1000 hashes its input.", kind="hypothesis", sure=0.75),
        _c("sub_1000 checks a password.", kind="hypothesis", sure=0.9, is_sure=True)])])))
    assert summary.index("checks a password") < summary.index("hashes its input") and "**sure**" in summary


def test_a_fact_is_proved_confirmed_or_short_with_a_high_score():
    short = " ".join(LONG.split()[:-1])  # exactly MAX_WORDS
    assert unsure.is_fact(_c(sure=unsure.FACT)) and unsure.is_fact(_c(short, sure=0.99))
    assert not unsure.is_fact(_c(sure=0.85)) and not unsure.is_fact(_c()) and not unsure.is_fact(_c(LONG, sure=0.99))
    assert not unsure.is_fact(_c(sure=0.99, swayed=True)) and not unsure.is_fact(_c(sure=0.99, judge="unjudged"))
    assert not unsure.is_fact(_c(sure=0.99, sure_by="Qwen3.5-4B-Q4_K_M.gguf"))
    assert unsure.is_fact(_c(LONG, by="rules")) and unsure.is_fact(_c(LONG, check={"result": "proved"}))
    assert unsure.is_fact(_c(LONG, analyst="right")) and not unsure.is_fact(_c(sure=0.99, analyst="wrong"))
    assert not unsure.is_fact(_c(check={"result": "unknown"}))


def _split(claims, disputed=(), **kw):
    """A report's data as collect() leaves it for a run the measured judge scored."""
    claims = [dict(c, fact=unsure.is_fact(c), **({"is_sure": True} if unsure.is_sure(c) else {})) for c in claims]
    return dict(_data(claims, disputed), split=True, **kw)


def test_a_report_without_measured_scores_has_no_guesses():
    data = _data([_c(), _c("sub_1000 adds 2.", sure=0.7, sure_by="other.gguf", fact=False)])
    assert report.guesses(data) == [] and "guess" not in report.model_only(data)
    assert "listed as facts" not in "\n".join(report._model_lines(data))


def test_the_model_lines_count_facts_and_guesses():
    gone = _c("sub_1000 is a parser.", struck_by="judge", judge_reason="nothing parses")
    refuted = _c("sub_1000 returns 2.", check={"result": "refuted"}, struck_by="symbolic", judge_reason="returns 1")
    data = _split([_c(sure=0.9), _c("sub_1000 adds 2.", sure=0.7), _c("sub_1000 has 3 calls.", by="rules")], [gone, refuted])
    lines = "\n".join(report._model_lines(data))
    assert "the model's 3 claims: 1 listed as facts, 2 as guesses**, which follow the facts under each task" in lines
    assert "marked **unsure** below" in lines
    lines = "\n".join(report._model_lines(dict(data, guesses="hide")))
    assert "2 as guesses**, which are in [report-guesses.md](report-guesses.md) and not here" in lines
    assert "marked **unsure** in [report-guesses.md]" in lines


def test_a_guess_says_why_and_is_never_marked_sure():
    data = _split([_c(sure=0.9), _c("sub_1000 adds 2.", sure=0.8599), _c(LONG, sure=0.95),
                   _c("sub_1000 adds 3.", sure=0.9, swayed=True), _c("sub_1000 adds 4.")])
    text = report.model_only(data)
    assert text.count("**sure**") == 1 and "- **sub_1000 returns 1.** _(behavior, high, **sure**)_" in text
    assert "- sub_1000 adds 2. _(behavior, high, guess: scored 0.85, under 0.86)_" in text  # cut off, not rounded up
    assert "guess: it says many things at once, in 26 words" in text
    assert "guess: the program's own text may have moved its score" in text
    assert "guess: no second look scored it" in text
    only = report.model_only(data, only_guesses=True)
    assert "returns 1" not in only and only.count("guess: ") == 4 and "model guesses only" in only
    hidden = report.model_only(dict(data, guesses="hide"))
    assert "returns 1" in hidden and "guess" not in hidden
    assert "No guess in this run." in report.model_only(_split([_c(sure=0.9)]), only_guesses=True)


def test_the_summary_puts_facts_first_and_can_leave_guesses_out():
    claims = [_c("sub_1000 hashes its input.", kind="hypothesis", sure=0.9, swayed=True),
              _c("sub_1000 checks a password.", kind="hypothesis", sure=0.9)]
    data = _split(claims)
    summary = "\n".join(report._summary(data))
    assert summary.index("checks a password") < summary.index("hashes its input")
    assert "hashes its input. _(hypothesis, high, guess)_" in summary and summary.count("**sure**") == 1
    summary = "\n".join(report._summary(dict(data, guesses="hide")))
    assert "checks a password" in summary and "hashes its input" not in summary


def test_the_written_report_keeps_facts_and_guesses_apart(tmp_path):
    """A run the measured judge scored: facts first under each task, guesses after them and in their own
    file; `--guesses hide` leaves them out of report.md, and every link in every file still opens."""
    import json
    import os
    import re
    import shutil
    import subprocess

    import pytest
    from conftest import CC, HERE
    from maid import cli
    from maid.binary import Binary
    from maid.coordinator import Coordinator
    from maid.db import connect
    from maid.heuristic import HeuristicModel
    from maid.verify import marks
    if shutil.which(CC) is None:
        pytest.skip(f"{CC} not available")
    exe, db = str(tmp_path / "probe"), str(tmp_path / "m.db")
    subprocess.run([CC, "-O1", "-fno-inline", "-o", exe, os.path.join(HERE, "fixtures", "review_probe.c")], check=True)
    Coordinator(db, Binary(exe), HeuristicModel(), timeout=120, log=lambda *a: None).run()
    con = connect(db)
    row = con.execute("SELECT id, attempts FROM tasks WHERE kind='func' AND state='done' LIMIT 1").fetchone()
    ev = con.execute("SELECT body FROM thread WHERE task_id=? AND kind='claim'", (row["id"],)).fetchone()
    cites = json.loads(ev["body"])["claim"]["cites"][:1]
    assert cites
    texts = {"It is a fact.": 0.9, "It is a guess.": 0.72, "It is doubted.": 0.2}
    claims = [{"claim": k, "kind": "behavior", "confidence": "medium", "cites": cites} for k in texts]
    for n, c in enumerate(claims):
        con.execute("INSERT INTO thread(task_id, author, kind, body, ts) VALUES(?, 'model', 'claim', ?, ?)",
                    (row["id"], json.dumps({"attempt": row["attempts"], "by": "model", "claim": c}), n))
    from maid.evidence import EvidenceStore
    from maid.db import get_meta
    alone = EvidenceStore(con, get_meta(con, "sha256")).put("note.write", "1", {"n": 1}, "a record only the doubted claim cites", {})
    claims[2]["cites"] = [{"ev": alone, "quote": "a record"}]
    scored = [dict(c, sure=texts[c["claim"]], sure_by=MODEL) for c in claims]
    con.execute("INSERT INTO thread(task_id, author, kind, body, ts) VALUES(?, 'verify-9', 'review', ?, 8)",
                (row["id"], json.dumps({"attempt": row["attempts"], "approved": True, "notes": [], "judge": "on",
                                        "marks": marks(scored[:2])})))
    con.execute("INSERT INTO thread(task_id, author, kind, body, ts) VALUES(?, 'verify-9', 'disputed', ?, 9)",
                (row["id"], json.dumps({"attempt": row["attempts"], "by": "judge",
                                        "claim": dict(scored[2], judge_reason="the code does not show it")})))
    con.commit()

    def links_open(out):
        for name in ("report.md", "report-model.md", "report-guesses.md"):
            text = open(os.path.join(out, name)).read()
            for link in re.findall(r"\]\(([^)#]+)", text):
                assert os.path.exists(os.path.join(out, link)), (name, link)

    out = str(tmp_path / "shown")
    report.write(con, out)
    data = json.load(open(os.path.join(out, "report.json")))
    assert data["split"] and data["guesses"] == "show"
    mine = {c["claim"]: c["fact"] for t in data["tasks"] for c in t["claims"] if c["claim"] in texts}
    assert mine == {"It is a fact.": True, "It is a guess.": False}
    md = open(os.path.join(out, "report.md")).read()
    guess = "- It is a guess. _(behavior, medium, by model, guess: scored 0.72, under 0.86)_"
    assert md.index("**It is a fact.**") < md.index("_Guesses, the model's reading and not facts:_") < md.index(guess)
    assert md.index(guess) < md.index("- It is doubted.")
    assert "- It is a guess. _(behavior, medium, guess)_" in md.split("\n## ")[1]  # the summary says so too
    assert "the model's 3 claims: 1 listed as facts, 2 as guesses" in md
    only = open(os.path.join(out, "report-guesses.md")).read()
    assert "It is a guess." in only and "It is doubted." in only and "It is a fact." not in only
    assert f"unconfirmed)_\n  - [`{alone}`]" in only  # the doubted claim's citation: with guesses hidden, its only view
    links_open(out)

    out = str(tmp_path / "hidden")
    assert cli.main(["--max-memory", "0", "report", "--db", db, "--out", out, "--guesses", "hide"]) == 0
    md = open(os.path.join(out, "report.md")).read()
    assert "**It is a fact.**" in md and "It is a guess." not in md and "It is doubted." not in md
    assert "- _2 guesses by the model, in [report-guesses.md](report-guesses.md)_" in md
    model = open(os.path.join(out, "report-model.md")).read()
    assert "It is a fact." in model and "It is a guess." not in model and "It is doubted." not in model
    assert open(os.path.join(out, "report-guesses.md")).read() == only
    assert json.load(open(os.path.join(out, "report.json")))["guesses"] == "hide"
    links_open(out)

    from maid.db import set_meta
    set_meta(con, "guesses", "hide")  # what `maid run --guesses hide` stores: a later `maid report` keeps to it
    con.commit()
    out = str(tmp_path / "as-run")
    assert cli.main(["--max-memory", "0", "report", "--db", db, "--out", out]) == 0
    assert "It is a guess." not in open(os.path.join(out, "report.md")).read()
    assert cli.main(["--max-memory", "0", "report", "--db", db, "--out", out, "--guesses", "show"]) == 0
    assert "- It is a guess." in open(os.path.join(out, "report.md")).read()


    # the judge doubted every claim it scored: still a run it judged, so the report is split and can hide them
    con.execute("DELETE FROM thread WHERE task_id=? AND author='model' AND kind='claim' AND ts < 2", (row["id"],))
    con.execute("UPDATE thread SET body=? WHERE task_id=? AND author='verify-9' AND kind='review'",
                (json.dumps({"attempt": row["attempts"], "approved": True, "notes": [], "judge": "on", "marks": {}}), row["id"]))
    con.commit()
    data = report.collect(con)
    assert data["split"] and not any(c.get("sure") is not None for t in data["tasks"] for c in t["claims"])
    out = str(tmp_path / "all-doubted")
    assert cli.main(["--max-memory", "0", "report", "--db", db, "--out", out, "--guesses", "hide"]) == 0
    assert "It is doubted." not in open(os.path.join(out, "report.md")).read()
    assert "It is doubted." in open(os.path.join(out, "report-guesses.md")).read()
    links_open(out)
