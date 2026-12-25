"""Rebuild-and-compare bench (bench/rebuild): cases, scoring, sandbox, coverage, blind sheets."""

import base64
import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

import pytest
from conftest import CC, HERE

BENCH = os.path.join(HERE, "..", "bench", "rebuild")
sys.path.insert(0, BENCH)
sys.path.insert(0, os.path.join(HERE, "..", "bench", "finetune"))
import baseline
import blind
import calib
import cases as casegen
import h2h
import heldout
import heldout_guard
import rebuild


def test_every_program_is_keyed_and_has_cases():
    for p in rebuild.PROGRAMS:
        key = rebuild.parse_key(p)
        assert any(k["fn"] == "main" for k in key), p
        assert all(k["out"] or k["fx"] for k in key), p
        a, b = casegen.generate(p), casegen.generate(p)
        assert a == b and len(a) == casegen.N, p
        assert {"normal", "edge", "error"} >= {c["kind"] for c in a}


def test_programs_are_never_trained_on():
    shas = heldout.source_shas()
    assert all(rebuild.sha256(rebuild.src_of(p)) in shas for p in rebuild.PROGRAMS)
    assert "rebuild" in heldout.BENCHES
    for p, r in rebuild.REAL.items():        # real tools: refused by project name or git URL
        assert heldout.project_hit(r["git"]), p


def test_real_tools_have_cases_and_no_key():
    for p in rebuild.REAL:
        assert rebuild.parse_key(p) == []
        cs = casegen.generate(p)
        assert len(cs) == casegen.N and any(c["kind"] == "error" for c in cs), p


def test_purpose_claims_are_told_apart():
    assert rebuild.is_purpose("sub_1289 is the main loop of the interpreter")
    assert not rebuild.is_purpose("sub_1289 compares rdi with 0x10 at 0x12a0")


def test_extract_and_endpoint_guard():
    assert rebuild.extract("x\n```c\nint main(){}\n```\n") == ("c", "int main(){}\n")
    assert rebuild.extract("```python\nprint(1)\n```")[0] == "python"
    assert rebuild.extract("no code") is None
    assert rebuild._local("http://127.0.0.1:8081/v1") and not rebuild._local("https://api.example.com/v1")


def test_blind_names_hide_the_arm():
    assert blind.neutral("FUN_00101289 calls sub_12e1") == "f_1289 calls f_12e1"


@pytest.fixture(scope="module")
def lru(tmp_path_factory):
    if shutil.which(CC) is None:
        pytest.skip("no C compiler")
    d = tmp_path_factory.mktemp("rb")
    full = str(d / "lru.full")
    subprocess.run([CC, "-O1", "-w", "-o", full, rebuild.src_of("lru")], check=True)
    cs = []
    for c in casegen.generate("lru")[:12]:
        data = rebuild._stdin_bytes(c)
        r = rebuild.sandboxed([full, *c["args"]], data, mem=None)
        cs.append({**c, "stdin_b64": base64.b64encode(data).decode(), "rc": r["rc"],
                   "out_b64": base64.b64encode(r["out"]).decode()})
    return d, full, cs


def _rewrite(d, name, fname, code):
    w = d / name
    w.mkdir()
    (w / fname).write_text(code)
    return str(w)


def test_source_passes_stub_and_mutant_fail(lru):
    d, _, cs = lru
    src = Path(rebuild.src_of("lru")).read_text()
    assert rebuild.compare_one(_rewrite(d, "src", "main.c", src), cs)["rate"] == 1.0
    assert rebuild.compare_one(_rewrite(d, "stub", "main.c", "int main(void){return 0;}\n"), cs)["rate"] < 0.25
    rates = [rebuild.compare_one(_rewrite(d, f"m{i}", "main.c", m), cs).get("rate", 0)
             for i, m in enumerate(rebuild.mutants(src, 4))]
    assert any(r < 1.0 for r in rates)
    bad = rebuild.compare_one(_rewrite(d, "broken", "main.c", "int main( {\n"), cs)
    assert not bad["compiled"] and "compile_error" in bad


def test_rewrite_has_no_network_and_limits(lru):
    if not rebuild.can_unshare():
        pytest.skip("unshare -rn not available here")
    d, _, cs = lru
    code = ("import socket, sys\ntry:\n    socket.create_connection(('1.1.1.1', 53), timeout=2); print('net')\n"
            "except OSError:\n    print('isolated')\n")
    w = _rewrite(d, "net", "main.py", code)
    r = rebuild.run_rebuilt(w, cs[0])
    assert r["out"].strip() == b"isolated"
    loop = _rewrite(d, "loop", "main.py", "while True: pass\n")
    assert rebuild.run_rebuilt(loop, cs[0])["rc"] != 0


def test_coverage_counts_model_claims_only(lru, tmp_path):
    _, full, _ = lru
    addr = rebuild.locate("find", rebuild.symbols(full))
    assert addr is not None
    rep = {"tasks": [{"lo": addr, "claims": [
        {"claim": f"sub_{addr:x} makes no direct calls", "by": "rules"},
        {"claim": f"sub_{addr:x} takes the key in rdi and returns the matching entry or 0", "by": "model"}]}]}
    (tmp_path / "report.json").write_text(json.dumps(rep))
    cov = rebuild.coverage(str(tmp_path), "lru", full)
    row = next(r for r in cov["functions"] if r["fn"] == "find")
    assert row["claims"] == 1 and row["in"] and row["out"] and not row["purpose"]
    main = next(r for r in cov["functions"] if r["fn"] == "main")
    assert main["claims"] == 0


def test_dwarf_signature_check(tmp_path):
    src = tmp_path / "s.c"
    src.write_text("int add(int a, int b) { return a + b; }\nvoid say(const char *s) { (void)s; }\n"
                   "int main(void) { say(\"x\"); return add(1, 2) - 3; }\n")
    dbg = str(tmp_path / "s.dbg")
    subprocess.run([CC, "-O0", "-g", "-o", dbg, str(src)], check=True)
    fns = {f["name"]: f for f in calib.dwarf_functions(dbg).values()}
    assert fns["add"]["params"] == 2 and fns["add"]["returns"]
    assert fns["say"]["params"] == 1 and not fns["say"]["returns"]
    assert calib.dwarf_check("add takes three arguments", fns["add"])
    assert calib.dwarf_check("add takes two arguments and returns their sum", fns["add"]) is None
    assert calib.dwarf_check("say returns a status code", fns["say"])
    assert calib.dwarf_check("say uses its second argument as a length", fns["say"])
    assert calib.dwarf_check("say prints its first argument", fns["say"]) is None


def test_reliability_numbers():
    r = calib.reliability([(0.9, 1), (0.9, 1), (0.1, 0), (0.1, 1)], bins=10)
    assert r["n"] == 4 and abs(r["auroc"] - 2.5 / 3) < 1e-9
    assert abs(r["ece"] - 0.25) < 1e-9          # bin 0.1: 0.5 vs 0.1 (x0.5); bin 0.9: 1.0 vs 0.9 (x0.5)


def test_calibration_never_fits_on_held_out(tmp_path):
    p = tmp_path / "rows.jsonl"
    p.write_text(json.dumps({"program": "lru", "claim": "x"}) + "\n")
    with pytest.raises(SystemExit):
        heldout_guard.refuse(str(p))
    p.write_text(json.dumps({"program": "some-training-program", "claim": "x"}) + "\n")
    heldout_guard.refuse(str(p))


def test_baseline_parses_orders_and_checks_quotes():
    s, cl = baseline.parse_claims('noise {"summary": "adds", "claims": [{"claim": "returns a+b", "kind": "out", '
                                  '"quote": "return a + b"}, {"claim": ""}]} tail')
    assert s == "adds" and len(cl) == 1 and cl[0]["kind"] == "out"
    assert baseline.quote_found("return  a + b", "int f(){\n  return a +   b;\n}")
    assert not baseline.quote_found("return a - b", "return a + b;")
    fns = [{"name": "main", "c": "x = helper(1); leaf();"}, {"name": "helper", "c": "leaf();"},
           {"name": "leaf", "c": "return 0;"}, {"name": "orphan", "c": ""}]
    names = [f["name"] for f in baseline.order(fns)]
    assert names.index("leaf") < names.index("helper") < names.index("main") and names[-1] == "orphan"


def test_h2h_reads_cost_from_maid_and_baseline(tmp_path):
    # maid's record is role -> purpose -> counters; summing one level read 0 (job 96)
    nested = {"author": {"claims": {"calls": 2, "prompt_tokens": 100, "completion_tokens": 20, "seconds": 1.5}},
              "judge": {"review": {"calls": 1, "prompt_tokens": 30, "completion_tokens": 5, "seconds": 0.5}}}
    (tmp_path / "report.json").write_text(json.dumps({"usage": nested}))
    u = h2h.usage(str(tmp_path))
    assert (u["prompt"], u["completion"], u["model_seconds"]) == (130, 25, 2.0)
    assert h2h.main(["budget", "--runs", str(tmp_path.parent), "--program", tmp_path.name]) is None
    # no usage in report.json: the run database's meta row
    import sqlite3
    db = tmp_path / "db"
    db.mkdir()
    (db / "report.json").write_text("{}")
    con = sqlite3.connect(db / "maid.db")
    con.execute("CREATE TABLE meta(k TEXT PRIMARY KEY, v TEXT NOT NULL)")
    con.execute("INSERT INTO meta VALUES('usage', ?)", (json.dumps(nested),))
    con.commit()
    con.close()
    assert h2h.usage(str(db))["prompt"] == 130
    assert "no report.md" in h2h.check(str(db))
    m = tmp_path / "b"
    m.mkdir()
    (m / "meta.json").write_text(json.dumps({"prompt_tokens": 40, "completion_tokens": 10, "seconds": 2}))
    assert h2h.usage(str(m))["prompt"] + h2h.usage(str(m))["completion"] == 50


def test_arms_with_one_name_stay_two_arms():
    assert rebuild.labels(["/x/v3/report", "/x/v2/report/"]) == ["v3/report", "v2/report"]
    assert rebuild.labels(["out/none", "out/report"]) == ["none", "report"]


def test_the_digest_tells_the_computed_description_when_there_is_one(tmp_path):
    fn = lambda name, lo, text: {"kind": "func", "name": name, "lo": lo, "hi": lo + 64, "claims": [{"claim": text, "by": "model"}]}
    rep = {"tasks": [fn("sub_1000", 0x1000, "It counts words."), fn("main", 0x2000, "It reads the options."),
                     {"kind": "strings", "claims": [{"claim": 'The string "hi" is stored at 0x3000.'}]}]}
    (tmp_path / "report.md").write_text("# r\n\n## Summary\n\nA word counter.\n\n## Next\n")
    (tmp_path / "report.json").write_text(json.dumps(rep))
    old = rebuild.digest(str(tmp_path), 6000)
    assert "kept model claims" in old and old.index("sub_1000") < old.index("main")
    # a summary longer than its share is cut at a line, and not left out whole
    (tmp_path / "report.md").write_text("# r\n\n## Summary\n\nA word counter.\n\n" + "- It counts a word.\n" * 60 + "\n## Next\n")
    long = rebuild.digest(str(tmp_path), 6000)
    assert "A word counter." in long and 10 < long.count("It counts a word.") < 60 and "more lines cut" in long and len(long) <= 6000
    (tmp_path / "report.md").write_text("# r\n\n## Summary\n\nA word counter.\n\n## Next\n")
    rep["spec"] = {"counts": {}, "behaviour": {"ev": "ev:1", "groups": [["-n", ["0x2010: -n: writes data_4010 = 1"]], ["Output", []]]},
                   "functions": [{"lo": lo, "name": n, "ev": "ev:2", "part_of": None, "lines":
                                  [f"; contract of {n}", f"{lo:#x}: takes no arguments", *([f"{lo:#x}: call f({i})" for i in range(900)] if n == "main" else [])]}
                                 for lo, n in ((0x500, "_init"), (0x1000, "sub_1000"), (0x2000, "main"))]}
    rep["explained"] = {"parts": [{"title": "-n", "claims": [{"claim": "Option -n numbers lines.", "shown": True},
                                                             {"claim": "Option -n sorts lines.", "shown": False}]}]}
    (tmp_path / "report.json").write_text(json.dumps(rep))
    new = rebuild.digest(str(tmp_path), 6000)
    assert len(new) <= 6000 and "A word counter." in new and "numbers lines" in new and "sorts" not in new and "_init" not in new
    assert new.index("-n: writes") < new.index("### main") < new.index("0x1000: takes no arguments") < new.index("counts words")
    assert '"hi" is stored' in new and "### Output" not in new and "contract of" not in new


def test_fit_cuts_material_to_leave_room_for_the_answer():
    built = []

    def build(chars):
        built.append(chars)
        return [{"role": "system", "content": "s"}, {"role": "user", "content": "x" * chars}]
    count = lambda _e, text: len(text) // 2
    msgs, mt = rebuild.fit(build, 26000, endpoint="-", ctx=16384, max_tokens=5000, counter=count)
    used = sum(count(None, m["content"]) + 8 for m in msgs) + 64
    assert used + mt <= 16384 and mt == 5000 and built[0] == 26000 and len(built) > 1
    msgs, mt = rebuild.fit(build, 4000, endpoint="-", ctx=16384, max_tokens=5000, counter=count)
    assert mt == 5000 and len(msgs[1]["content"]) == 4000
    with pytest.raises(ValueError):           # a prompt that cannot leave room for a program
        rebuild.fit(lambda c: [{"role": "user", "content": "x" * 40000}], 26000, endpoint="-", ctx=16384,
                    max_tokens=5000, counter=count)


def test_one_failing_program_does_not_stop_the_arm(tmp_path, monkeypatch):
    import urllib.error
    calls = []

    def chat(endpoint, msgs, **kw):
        calls.append(len(msgs[1]["content"]))
        raise urllib.error.HTTPError("u", 400, "Bad Request", {}, None)
    monkeypatch.setattr(rebuild, "chat", chat)
    monkeypatch.setattr(rebuild, "server_ctx", lambda e, d: d)
    monkeypatch.setattr(rebuild, "count_tokens", lambda e, t: len(t) // 2)
    a = rebuild.argparse.Namespace(endpoint="http://127.0.0.1:9/v1", allow_remote=False, out=str(tmp_path), arm="report",
                                   ctx=16384, programs=["lru", "glob"], runs=str(tmp_path / "missing"), code=None,
                                   baseline=None, prompt_chars=26000, fix_rounds=2, max_tokens=5000, model_name=None,
                                   timeout=5, key_env=None, seed=1)
    rebuild.do_rebuild(a)                     # no report for either program: both recorded, neither stops the arm
    for p in ("lru", "glob"):
        err = json.loads((tmp_path / "report" / p / "error.json").read_text())
        assert "FileNotFoundError" in err["error"] and not (tmp_path / "report" / p / "done.json").exists()
    a.arm = "none"
    rebuild.do_rebuild(a)
    assert "HTTP 400" in json.loads((tmp_path / "none" / "lru" / "error.json").read_text())["error"]
    r = rebuild.compare_one(str(tmp_path / "none" / "lru"), [])
    assert "harness_error" in r and "rate" not in r


def test_baseline_survives_a_refused_call(monkeypatch):
    import urllib.error
    seen = []

    def call(a, system, user, max_tokens):
        seen.append(len(user))
        if len(user) > 100:
            raise urllib.error.HTTPError("u", 400, "Bad Request", {}, None)
        return "{}", 1, 1
    monkeypatch.setattr(baseline, "call", call)
    c = baseline.Calls(None)
    assert c("s", "x" * 150, 10) == ("{}", 1, 1) and seen == [150, 75 + len("\n[... cut to fit]")]
    assert c("s", "x" * 1000, 10) == ("", 0, 0) and c.failed == 1
    c("s", "x" * 1000, 10)
    with pytest.raises(SystemExit):
        c("s", "x" * 1000, 10)


def test_blind_sheet_samples_shown_claims_per_arm(lru, tmp_path):
    d, _full, _ = lru
    for arm in ("C", "B"):
        with open(tmp_path / f"{arm}.jsonl", "w") as f:
            f.writelines(json.dumps({"n": n, "func": "sub_1189", "kept": n < 60,
                                    "claim": {"claim": f"{arm} claim {n}", "cites": []}}) + "\n" for n in range(70))

    def run(out):
        blind.main(["make", "--arm", f"C={tmp_path}/C.jsonl", "--arm", f"B={tmp_path}/B.jsonl", "--programs", "lru",
                    "--build", str(d), "--out", str(out), "--claims-per-arm", "40"])
        key = json.loads((out / "key.json").read_text())["claims"]
        return [json.loads(x)["claim"] for x in (out / "claims-to-grade.jsonl").read_text().splitlines()], key
    a, key = run(tmp_path / "s1")
    b, _ = run(tmp_path / "s2")
    assert a == b and len(a) == 80                                  # seeded: the same sample every time
    assert sum(v["arm"] == "C" for v in key.values()) == 40 and all(v["kept"] for v in key.values())


def test_hosted_rewriter_keeps_to_its_cap(tmp_path, monkeypatch):
    import threading
    from http.server import BaseHTTPRequestHandler, HTTPServer
    seen = []

    class H(BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def do_POST(self):
            body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            seen.append((self.path, self.headers.get("x-api-key"), sorted(body)))
            out = "```c\n" + Path(rebuild.src_of("lru")).read_text() + "```"
            data = json.dumps({"content": [{"type": "text", "text": out}],
                               "usage": {"input_tokens": 3000, "output_tokens": 2000}}).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(data)
    srv = HTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    monkeypatch.setenv("ANTHROPIC_API_KEY", "k")
    monkeypatch.setattr(rebuild, "compile_rebuilt", lambda src, exe: None)
    spend = tmp_path / "spend.json"
    base = ["rebuild", "--arm", "source", "--endpoint", f"http://127.0.0.1:{srv.server_address[1]}/v1",
            "--api", "anthropic", "--model-name", "claude-sonnet-5-5", "--out", str(tmp_path / "r"),
            "--spend-file", str(spend), "--max-tokens", "8000"]
    monkeypatch.setenv("REBUILD_ALLOW_ROOT", "1")
    rebuild.main([*base, "--programs", "lru", "--max-dollars", "1"])
    assert seen[0][0] == "/v1/messages" and seen[0][1] == "k" and "temperature" not in seen[0][2]
    got = json.loads(spend.read_text())
    assert got["calls"] == 1 and abs(got["dollars"] - (3000 * 2 + 2000 * 10) / 1e6) < 1e-9
    # the worst case of the next call (prompt + 8000 answer tokens at $10/M) does not fit under $0.10
    with pytest.raises(SystemExit) as e:
        rebuild.main([*base, "--programs", "glob", "--max-dollars", "0.10"])
    assert e.value.code == 4 and len(seen) == 1 and not (tmp_path / "r" / "source" / "glob" / "done.json").exists()


@pytest.mark.parametrize("cap", ["nan", "inf", "0", "-1"])
def test_a_cap_is_a_sum_of_money(cap, tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("REBUILD_ALLOW_ROOT", "1")
    monkeypatch.setattr(rebuild, "chat", lambda *a, **kw: pytest.fail("a paid call was made"))
    with pytest.raises(SystemExit) as e:
        rebuild.main(["rebuild", "--arm", "source", "--endpoint", "http://127.0.0.1:9/v1", "--api", "anthropic", "--model-name", "claude-sonnet-5-5",
                      "--out", str(tmp_path / "r"), "--programs", "lru", f"--max-dollars={cap}", "--spend-file", str(tmp_path / "s.json")])
    assert e.value.code == 2 and "not a cap" in capsys.readouterr().err


def test_a_lost_answer_counts_and_a_program_the_cap_stopped_has_no_score(tmp_path, monkeypatch):
    calls = []

    def chat(*a, **kw):
        calls.append(1)
        raise TimeoutError("timed out")
    monkeypatch.setenv("REBUILD_ALLOW_ROOT", "1")
    monkeypatch.setattr(rebuild, "chat", chat)
    base = ["rebuild", "--arm", "source", "--endpoint", "http://127.0.0.1:9/v1", "--api", "anthropic", "--model-name", "claude-sonnet-5-5", "--out",
            str(tmp_path / "r"), "--spend-file", str(tmp_path / "spend.json"), "--max-tokens", "8000", "--max-dollars", "0.13"]
    rebuild.main([*base, "--programs", "lru"])
    assert len(calls) == 1 and 0.08 <= json.loads((tmp_path / "spend.json").read_text())["dollars"] <= 0.13
    with pytest.raises(SystemExit) as e:  # a second worst case no longer fits
        rebuild.main([*base, "--programs", "glob"])
    assert e.value.code == 4 and len(calls) == 1
    r = rebuild.compare_one(str(tmp_path / "r" / "source" / "glob"), [])
    assert r == {"harness_error": "not run", "cases": 0}


def test_cases_that_are_not_there_stop_the_scoring_before_a_rewrite_runs(tmp_path, monkeypatch):
    monkeypatch.setenv("REBUILD_ALLOW_ROOT", "1")
    monkeypatch.setattr(rebuild, "compare_one", lambda *a: pytest.fail("a rewrite was run"))
    for p in ("glob", "lru"):
        (tmp_path / "r" / p).mkdir(parents=True)
    (tmp_path / "cases").mkdir()
    (tmp_path / "cases" / "glob.jsonl").write_text('{"id": "000"}\n')
    with pytest.raises(SystemExit, match="no cases of lru in .*--cases"):
        rebuild.main(["compare", "--rebuilt", str(tmp_path / "r"), "--cases", str(tmp_path / "cases")])
    assert not (tmp_path / "r" / "scores.json").exists()


def test_the_paid_job_compares_with_reports_that_kept_their_summary(tmp_path):
    """Two programs, a python that only writes down what it is asked: lru lost its summary in job v3, glob did not."""
    v3, v4 = tmp_path / "rebuild-v3", tmp_path / "rebuild-v4"
    for p in ("lru", "glob"):
        for d in (v3 / "maid" / p, v4 / "computed" / p, v4 / "explained" / p):
            d.mkdir(parents=True)
            (d / "report.json").write_text("{}")
        (v3 / "rebuilt-sonnet" / "v3" / "report" / p).mkdir(parents=True)
        (v3 / "rebuilt-sonnet" / "v3" / "report" / p / "done.json").write_text(f'"old {p}"')
    (tmp_path / "cases").mkdir()
    for p in ("lru", "glob"):
        (tmp_path / "cases" / f"{p}.jsonl").write_text("{}\n")
    py, who = tmp_path / "py", tmp_path / "bin" / "id"
    who.parent.mkdir()
    py.write_text(f'#!/bin/bash\necho "${{@:2}}" >> "{tmp_path}/asked"\n')
    who.write_text("#!/bin/bash\necho 1000\n")  # (the job refuses root, and starts nothing here)
    for x in (py, who):
        x.chmod(0o755)
    env = {**os.environ, "PATH": f"{who.parent}:{os.environ['PATH']}", "REBUILD_REPO": os.path.abspath(os.path.join(HERE, "..")), "E": str(tmp_path), "PY": str(py), "MODEL": "none",
           "PROGS": "lru glob", "LOST": "lru", "REBUILD_CASES": str(tmp_path / "cases")}
    job = ["bash", os.path.join(BENCH, "jobs", "job-rebuild-v4-sonnet.sh")]
    r = subprocess.run(job, env=env, capture_output=True, text=True, timeout=60)
    assert r.returncode == 0, r.stdout + r.stderr
    asked = (tmp_path / "asked").read_text().splitlines()
    at = [(re.search(r"--programs (\w+)", x)[1], re.search(r"--runs (\S+)", x)[1]) for x in asked if x.startswith("rebuild ")]
    assert at == [("lru", str(v3 / "maid")), ("lru", str(v4 / "computed")), ("lru", str(v4 / "explained")),
                  ("glob", str(v4 / "computed")), ("glob", str(v4 / "explained"))]
    whole = v4 / "rebuilt-sonnet" / "whole" / "report"
    assert (whole / "glob" / "done.json").read_text() == '"old glob"' and not (whole / "lru").exists()
    (v3 / "rebuilt-sonnet" / "v3" / "report" / "glob" / "done.json").unlink()  # nothing to take over: said before anything is paid for
    (tmp_path / "asked").unlink()
    assert subprocess.run(job, env=env, capture_output=True, timeout=60).returncode == 1 and not (tmp_path / "asked").exists()


@pytest.mark.parametrize("job", ["job-rebuild-v4.sh", "job-rebuild-v4-sonnet.sh"])
def test_a_job_in_a_checkout_without_the_build_folder_says_so_and_starts_nothing(job, tmp_path):
    if job.endswith("sonnet.sh") and os.geteuid() == 0:
        pytest.skip("the job refuses root first")
    (tmp_path / "rebuild-v4").mkdir()
    (tmp_path / "bin").mkdir()
    (tmp_path / "bin" / "lru.strip").write_bytes(b"x")
    (tmp_path / "bin" / "cases").mkdir()
    (tmp_path / "bin" / "cases" / "lru.jsonl").write_text("{}\n")
    env = {**os.environ, "REBUILD_REPO": os.path.abspath(os.path.join(HERE, "..")), "E": str(tmp_path), "PY": sys.executable, "ALLOW_ROOT": "1",
           "MODEL": "none", "PROGS": "lru glob", "BUILD": str(tmp_path / "bin"), "ENDPOINT": "http://127.0.0.1:9/v1", "M9": "x"}
    env.pop("REBUILD_CASES", None)
    script = f'serve() {{ touch "{tmp_path}/served"; }}; export -f serve; bash "{os.path.join(BENCH, "jobs", job)}"'
    r = subprocess.run(["bash", "-c", script], env=env, capture_output=True, text=True, timeout=120)
    said = (tmp_path / "rebuild-v4" / "job.log").read_text()
    assert r.returncode == 1 and "of: glob (set BUILD" in said and str(tmp_path / "bin") in said, r.stderr
    assert not (tmp_path / "served").exists() and not (tmp_path / "rebuild-v4" / "rebuilt-sonnet").exists()
