"""codejudge.py: the judge that reads the whole function and whose certainty is used (docs/ACCURACY.md, iteration 10)."""

import json
import math
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest

from maid import codejudge, unsure
from maid.db import connect, to_db
from maid.evidence import EvidenceStore
from maid.llm import FallbackModel, OpenAICompatModel
from maid.verify import judge_claims, marks


class Server:
    """right(prompt), wrong(prompt): P(yes) for each question. probs=False: a server without probabilities."""

    def __init__(self, right=lambda p: 0.9, wrong=lambda p: 0.1, probs=True, limit=None):
        self.seen = seen = []

        class H(BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def do_GET(self):
                self.send_response(404)
                self.end_headers()

            def do_POST(self):
                b = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
                seen.append(b)
                text = b["messages"][1]["content"]
                if limit and len(text) > limit:
                    self.send_response(400)
                    self.end_headers()
                    return
                if "response_format" in b:
                    c = {"message": {"content": json.dumps({"verdicts": [{"reason": "r", "line": "l", "supported": False}]})}}
                else:
                    p = (right if codejudge.RIGHT in text else wrong)(text)
                    c = {"message": {"content": "Yes"}, "finish_reason": "length"}
                    if probs:
                        c["logprobs"] = {"content": [{"token": "Yes", "top_logprobs": [
                            {"token": "Yes", "logprob": math.log(p / 2)}, {"token": " yes", "logprob": math.log(p / 2)},
                            {"token": "No", "logprob": math.log(1 - p)}, {"token": "The", "logprob": -9.0}]}]}
                out = json.dumps({"choices": [c], "usage": {"prompt_tokens": 5, "completion_tokens": 1}}).encode()
                self.send_response(200)
                self.send_header("Content-Length", str(len(out)))
                self.end_headers()
                self.wfile.write(out)

        self.srv = HTTPServer(("127.0.0.1", 0), H)
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()
        self.model = OpenAICompatModel(f"http://127.0.0.1:{self.srv.server_port}/v1")
        self.model.retry_delays = ()


@pytest.fixture()
def serve():
    made = []

    def make(**kw):
        made.append(Server(**kw))
        return made[-1]
    yield make
    for s in made:
        s.srv.shutdown()


@pytest.fixture()
def board(tmp_path):
    con = connect(str(tmp_path / "b.db"))
    st = EvidenceStore(con, "s")
    ids = {}
    for name, lo in (("a", 0x1000), ("b", 0x2000)):
        con.execute("INSERT INTO tasks(kind, key, state, lo, hi, payload, created, updated) VALUES('func', ?, 'review', ?, ?, '{}', 0, 0)",
                    (hex(lo), lo, lo + 0x20))
        ids[name] = st.put("disasm.range", "1", {"start": hex(lo)}, "; function\n" + "\n".join(
            f"{lo + 4 * i:#x}: mov eax, {i:#x}" for i in range(12)), {}, lo, lo + 0x30)
    task = codejudge.task_of(st, con.execute("SELECT id FROM tasks WHERE lo = 4096").fetchone()[0])
    return st, task, ids


def claim(text, ev):
    return {"claim": text, "kind": "behavior", "cites": [{"ev": ev, "quote": "mov eax, 0x1"}]}


def test_the_score_is_the_mean_of_both_questions(serve, board):
    st, task, ids = board
    s = serve(right=lambda p: 0.8 if "good" in p else 0.6, wrong=lambda p: 0.2 if "good" in p else 0.5)
    scores = []
    v, why = judge_claims(st, s.model, [claim("sub_1000 is good.", ids["a"]), claim("sub_1000 is odd.", ids["a"])], task=task,
                          scores=scores)
    assert v == [True, False] and scores == [pytest.approx(0.8), pytest.approx(0.55)]
    assert why[0] == ("", "") and "0.55" in why[1][0]
    assert all(b["max_tokens"] == 1 and b["logprobs"] and b["temperature"] == 0 for b in s.seen) and len(s.seen) == 4
    assert s.model.usage.snapshot()["judge"]["calls"] == 4


def test_it_reads_the_function_and_the_functions_the_claim_names(serve, board):
    st, task, ids = board
    s = serve()
    judge_claims(st, s.model, [claim("sub_1000 calls sub_2000.", ids["a"])], task=task)
    text = s.seen[0]["messages"][1]["content"]
    assert "; whole code of sub_1000" in text and "; whole code of sub_2000" in text
    assert "0x101c: mov eax, 0x7" in text
    code = text.split("whole code of sub_1000")[1].split("whole code of")[0]
    assert "0x1020:" not in code  # past the function's end
    assert text.index("whole code") < text.index("CLAIM:")


def test_code_edited_after_it_was_stored_is_not_read(board):
    st, task, ids = board
    st.con.execute("UPDATE evidence SET text = replace(text, 'eax, 0x7', 'eax, 0x99') WHERE ev_id = ?", (ids["a"],))
    out = codejudge.whole_code(st, task, "sub_1000 calls sub_2000.")
    assert len(out) == 1 and "sub_2000" in out[0]


def test_code_at_a_kernel_address_is_read(board):
    st, _, _ = board
    lo = 0xffff800000001000
    st.con.execute("INSERT INTO tasks(kind, key, state, lo, hi, payload, created, updated) VALUES('func', 'k', 'review', ?, ?, '{}', 0, 0)",
                   (to_db(lo), to_db(lo + 8)))
    st.put("disasm.range", "1", {"start": hex(lo)}, f"{lo:#x}: nop\n{lo + 8:#x}: ret", {}, lo, lo + 9)
    task = codejudge.task_of(st, st.con.execute("SELECT id FROM tasks WHERE key = 'k'").fetchone()[0])
    want = [f"; whole code of sub_{lo:x}\n{lo:#x}: nop"]
    assert task["lo"] == lo and codejudge.whole_code(st, task, "x") == want
    assert codejudge.whole_code(st, None, f"sub_{lo:x} returns, sub_{'f' * 20} does not exist") == want


def test_a_server_without_probabilities_gets_the_first_judge_from_then_on(serve, board):
    st, task, ids = board
    s = serve(probs=False)
    scores = []
    v, why = judge_claims(st, s.model, [claim("sub_1000 x.", ids["a"])], task=task, scores=scores)
    assert v == [False] and why == [("r", "l")] and scores == []
    n = len(s.seen)
    judge_claims(st, s.model, [claim("sub_1000 y.", ids["a"])], task=task)
    assert len(s.seen) == n + 1  # not asked for probabilities again


def test_a_prompt_the_server_refuses_is_asked_at_half(serve, board):
    st, task, ids = board
    ev = st.put("disasm.range", "1", {"long": 1}, "\n".join(f"{0x1000 + i:#x}: nop ; {'x' * 400}" for i in range(32)), {}, 0x1000, 0x1020)
    s = serve(limit=9000)
    v, _ = judge_claims(st, s.model, [claim("sub_1000 x.", ev)], task=task)
    assert v == [True] and codejudge.usable(s.model)
    assert len(s.seen) == 3


@pytest.mark.parametrize("name,value", [("judge_style", "cited"), ("judge_votes", 2), ("judge_abstain", True)])
def test_the_settings_of_the_first_judge_select_it(serve, name, value):
    m = serve().model
    assert codejudge.usable(m) and codejudge.usable(FallbackModel([m, m]))
    setattr(m, name, value)
    assert not codejudge.usable(m)


def test_a_hosted_model_and_a_plain_judge_are_asked_as_before():
    from maid.hosted import AnthropicModel, OpenAIModel
    assert AnthropicModel.judge_style == OpenAIModel.judge_style == "cited"
    assert not codejudge.usable(object())


def test_no_weight_on_yes_or_no_is_no_verdict():
    r = {"choices": [{"logprobs": {"content": [{"top_logprobs": [{"token": "The", "logprob": 0.0}]}]}}]}
    assert codejudge.yes_share(r) is None
    for bad in ({}, {"choices": [{"logprobs": None}]}, {"choices": [{"logprobs": {"content": [{"top_logprobs": []}]}}]}):
        with pytest.raises(codejudge.NoProbabilities):
            codejudge.yes_share(bad)


def test_a_long_claim_that_passed_on_whole_code_is_stated():
    long = {"claim": "word " * 40, "kind": "behavior", "by": "model"}
    assert unsure.reason(long) and unsure.reason(dict(long, sure=0.8)) is None
    assert marks([dict(long, sure=0.8)])[long["claim"]] == {"sure": 0.8}


def _code(lo, n, pad=60):
    return f"; whole code of sub_{lo:x}\n" + "\n".join(f"{lo + 4 * i:#x}: mov eax, {i}  ; {'x' * pad}" for i in range(n))


def test_the_function_under_review_gets_the_room_first():
    """Review 4, A1: a 128-instruction part was sent as 46 instructions with room left over."""
    from maid.llm import fit_evidence
    own, callee = _code(0x1000, 128), _code(0x9000, 40)
    cited = "[ev:1] disasm.range\n" + "\n".join(own.splitlines()[5:12] + ["0x8000: call rax  ; elsewhere"])
    facts = "; facts proven by code (not under review):\n" + "it calls puts\n" * 30
    shown = [own, callee, cited, facts]
    room = len(own) + 1500
    equal, got = fit_evidence(shown, room), codejudge.filled(shown, room, 0x1000)
    assert equal.count("0x1") < 80 and own in got and len(got) <= room
    assert "0x8000: call rax" in got and got.count(own.splitlines()[6]) == 1  # a cited line it already holds is not repeated
    assert facts.strip() in got and "sub_9000" in got and "\n..." in got  # the callee gets what is left
    assert codejudge.filled(shown, 10 ** 6, 0x1000) == fit_evidence(shown, 10 ** 6)


@pytest.mark.parametrize("room", [300, 900, 3000, 9000, 14000])
@pytest.mark.parametrize("lo", [0x1000, None])
def test_filled_evidence_never_passes_its_room_and_keeps_the_cited_lines(room, lo):
    own = _code(0x1000, 300)
    cited = "[ev:1] disasm.range\n" + own.splitlines()[290]
    got = codejudge.filled([own, _code(0x9000, 300), cited, "; facts proven by code\nf"], room, lo)
    assert len(got) <= room and (room < 900 or cited.splitlines()[1] in got)
