"""The combined claim score and keep threshold, a measurement tool (docs/CALIBRATION.md; maid run has
no keep gate since docs/ABLATION.md), in replay, and reason-first author steps."""

import json
import os
import random

import pytest
from conftest import HERE

from maid import accuracy, calibrate, llm
from maid.db import connect
from maid.llm import OpenAICompatModel

BANK = os.path.join(HERE, "..", "bench", "accuracy")
COMBO = os.path.join(BANK, "combo.strip")


# ------------------------------------------------------------------ score and threshold
def test_binomial_tail():
    assert calibrate.binom_cdf(0, 10, 0.1) == pytest.approx(0.9 ** 10)
    assert calibrate.binom_cdf(10, 10, 0.3) == 1.0
    assert calibrate.binom_cdf(2, 400, 0.1) < 1e-15  # no underflow to garbage


def _rows(n=400, seed=0):
    rnd = random.Random(seed)
    out = []
    for k in range(n):
        ok = rnd.random() < 0.7
        judge = rnd.random() < (0.85 if ok else 0.3)
        out.append({"func": f"f{k // 4}", "true": ok, "kept": judge, "replay_kept": judge,
                    "claim": {"claim": f"claim {k}", "kind": "behavior", "confidence": "high"},
                    "signals": {"judge": "supported" if judge else "disputed", "check": "", "blind": "",
                                "cite_tools": [], "roles": []}})
    return out


def test_fit_learns_the_judge_and_the_threshold_certifies_the_target():
    rows = _rows()
    m = calibrate.fit(rows)
    w = dict(zip(m["names"], m["weights"]))
    assert w["judge_supported"] > 0.5 > -0.5 > w["judge_disputed"]
    pairs = [(calibrate.score(m, r["claim"], r["signals"]), r["true"]) for r in rows]
    t = calibrate.threshold(pairs, 0.8, 0.9)
    assert t is not None
    kept = [ok for s, ok in pairs if s >= t]
    assert sum(kept) / len(kept) >= 0.8
    assert calibrate.threshold(pairs, 0.99, 0.9) is None  # the data cannot support 99%


def test_split_keeps_a_functions_claims_together_and_dedupe_drops_repeats():
    rows = _rows(200)
    parts = calibrate.split(rows)
    seen = [{calibrate.group_of(r) for r in p} for p in parts]
    assert not (seen[0] & seen[1]) and not (seen[1] & seen[2]) and sum(map(len, parts)) == 200
    twice = rows[:3] + [dict(rows[0])]
    assert len(calibrate.dedupe(twice)) == 3


def test_function_mode_is_split_conformal():
    assert calibrate.function_threshold([0.0] * 5 + [0.5, 0.6, 0.7, 0.8], 0.8) == 0.7  # the 8th of 9
    assert calibrate.function_threshold([0.1, 0.2], 0.9) is None  # 2 functions cannot certify 90%
    risks = calibrate.function_risks({"a": [(0.9, True), (0.4, False)], "b": [(0.7, True)]})
    assert risks == [0.0, 0.4]


def test_keep_gate_without_a_threshold_keeps_and_says_so():
    cal = {"version": 1, "model": calibrate.fit(_rows(40)), "calibration": [[0.9, True], [0.8, False]],
           "functions": [0.1], "sources": ["bank.jsonl"]}
    g = calibrate.KeepGate(cal, 0.9, 0.9)
    assert g.threshold is None and g.keeps({"claim": "x", "kind": "behavior"}, {})[0]
    assert "No keep threshold certifies 90%" in g.statement()
    with pytest.raises(ValueError):
        calibrate.KeepGate(cal, 90, 0.9)


def test_agreement_comes_from_the_vote_note():
    assert calibrate.agreement_of({"validator_notes": ["self-consistency: made in 2 of 3 samples"]}) == 2 / 3
    assert calibrate.agreement_of({"agreement": 1}) == 1.0 and calibrate.agreement_of({}) is None
    rows = _rows(60)
    for r in rows:
        r["signals"]["agreement"] = 1.0 if r["true"] else 0.34
    assert "agreement" in calibrate.fit(rows)["names"]  # a signal every row has joins the score


def test_replay_writes_signals_and_calibrate_builds_a_file(tmp_path):
    from maid.cli import main
    rows = accuracy.load(os.path.join(BANK, "combo-4b-20261208.jsonl"))
    out = accuracy.replay(rows, connect(os.path.join(BANK, "combo-4b-20261208.db")), None, None)
    sig = [r for r in out if "signals" in r]
    # claims the validator strikes (rule 8 among them) never reach the signals
    assert len(sig) > 70 and all(set(r["signals"]) >= {"judge", "check", "blind", "cite_tools"} for r in sig)
    p = tmp_path / "rp.jsonl"
    accuracy.save(str(p), out)
    assert main(["accuracy", "calibrate", str(p), "--out", str(tmp_path / "cal.json"), "--keep-mode", "functions",
                 "--keep-target", "0.6"]) == 0
    cal = calibrate.load(str(tmp_path / "cal.json"))
    assert cal["mode"] == "functions" and cal["sizes"]["claims"] > 50 and cal["calibration"]
    gate = calibrate.KeepGate(cal)
    re = accuracy.replay(rows[:20], connect(os.path.join(BANK, "combo-4b-20261208.db")), None, None, gate=gate)
    assert all("score" in r for r in re if "signals" in r and r.get("by") != "rules")


# ------------------------------------------------------------------ reason first, then JSON
class _Reply:
    status_code = 200
    is_redirect = False

    def __init__(self, content):
        self.content = content

    def raise_for_status(self):
        pass

    def json(self):
        c = self.content if isinstance(self.content, str) else json.dumps(self.content)
        return {"choices": [{"finish_reason": "stop", "message": {"content": c}}]}


def test_reason_first_thinks_in_text_then_converts(monkeypatch):
    m = OpenAICompatModel("http://127.0.0.1:9/v1", reason_first=True)
    bodies = []

    def post(body):
        bodies.append(body)
        if "response_format" not in body:
            return _Reply("sub_1 calls puts at 0x10 (ev:1). Nothing else shown.")
        return _Reply({"claims": [], "next": "done"})
    monkeypatch.setattr(m, "_post", post)
    monkeypatch.delenv(llm.RECORD_ENV, raising=False)
    out = m.act([{"role": "system", "content": "s"}, {"role": "user", "content": "u"}], {"type": "object"})
    assert out == {"claims": [], "next": "done"}
    assert len(bodies) == 2 and "response_format" not in bodies[0] and bodies[0]["max_tokens"] == llm.REASON_TOKENS
    conv = bodies[1]["messages"]
    assert conv[2] == {"role": "assistant", "content": "sub_1 calls puts at 0x10 (ev:1). Nothing else shown."}
    assert conv[3]["content"] == llm.REASON_CONVERT and "response_format" in bodies[1]
    assert set(m.usage.snapshot()) == {"author", "author-reason"}


def test_reason_first_skips_repairs_and_falls_back_on_a_bad_reply(monkeypatch):
    m = OpenAICompatModel("http://127.0.0.1:9/v1", reason_first=True)
    bodies = []

    def post(body):
        bodies.append(body)
        return _Reply("" if "response_format" not in body else {"claims": [], "next": "done"})
    monkeypatch.setattr(m, "_post", post)
    monkeypatch.delenv(llm.RECORD_ENV, raising=False)
    m.act([{"role": "system", "content": "s"}, {"role": "user", "content": "u"}], {"type": "object"})
    assert len(bodies) == 2 and len(bodies[1]["messages"]) == 2  # empty notes: JSON from the first token
    bodies.clear()
    m.act([{"role": "system", "content": "s"}, {"role": "user", "content": "u"},
           {"role": "assistant", "content": "{}"}, {"role": "user", "content": "rejected"}], {"type": "object"})
    assert len(bodies) == 1  # a repair round is one call



def test_think_first_and_computed_facts_are_the_default_where_they_were_measured(tmp_path):
    """docs/ACCURACY.md, iteration 12: a local writer gets both; the rules and a hosted one get no facts;
    a flag always wins; a replay follows its recording."""
    from argparse import Namespace

    from maid import cli
    from maid.replaymodel import ReplayModel

    ns = lambda **k: Namespace(**{"model": "openai", "provider": "local", "values": None, "reason_first": None, **k})  # noqa: E731
    assert cli._reason_first(ns()) and not cli._reason_first(ns(reason_first=False))
    assert cli._values(ns(), None) == "on"
    assert cli._values(ns(values="off"), None) == "off"
    assert cli._values(ns(model="heuristic"), None) == "off"
    assert cli._values(ns(provider="anthropic"), None) == "off"
    assert cli._values(ns(provider="anthropic", values="on"), None) == "on"

    def recording(name, *rows):
        d = tmp_path / name
        d.mkdir()
        (d / "1.jsonl").write_text("".join(json.dumps(r) + "\n" for r in rows))
        return ReplayModel(str(d))

    old = recording("old", {"kind": "act", "messages": [{"role": "user", "content": "x"}], "reply": {}})
    assert not old.reason_first and cli._values(ns(), old) == "off"
    new = recording("new", {"kind": "act-reason", "messages": [{"role": "user", "content": "The values.view record"}],
                            "reply": "notes"})
    assert new.reason_first and cli._values(ns(), new) == "on"


def test_worker_processes_are_told_the_reason_first_setting(tmp_path):
    from argparse import Namespace

    from maid import cli

    base = dict(procs=1, provider="local", model="openai", endpoint="http://127.0.0.1:9/v1", judge_endpoint=None,
                fallback_endpoint=None, max_memory=1, binary=str(tmp_path / "b"), strict=False)
    assert "--reason-first" in cli._procs(Namespace(**base, reason_first=None), "x.db")[0]
    assert "--no-reason-first" in cli._procs(Namespace(**base, reason_first=False), "x.db")[0]
