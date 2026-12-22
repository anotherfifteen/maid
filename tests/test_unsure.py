"""unsure.py: which claims maid states and which it only reports as unsure, and the report's marks."""

from maid import report, unsure

LONG = "sub_1000 " + " ".join(["reads"] * unsure.MAX_WORDS)  # MAX_WORDS + 1 words


def _c(text="sub_1000 returns 1.", **kw):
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


def test_the_report_marks_and_counts_sure_claims():
    data = _data([_c(sure=0.9, is_sure=True), _c("sub_1000 adds 2.", sure=0.75)])
    assert "sure of 1 of the model's 2 claims" in "\n".join(report._model_lines(data))
    text = report.model_only(data)
    assert text.count("**sure**") == 1 and "**unsure**" not in text
    summary = "\n".join(report._summary(dict(data, tasks=[dict(data["tasks"][0], claims=[
        _c("sub_1000 hashes its input.", kind="hypothesis", sure=0.75),
        _c("sub_1000 checks a password.", kind="hypothesis", sure=0.9, is_sure=True)])])))
    assert summary.index("checks a password") < summary.index("hashes its input") and "**sure**" in summary
