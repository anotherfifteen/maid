"""The computed description after a run (spec.py): what it keeps, what it shows, and the check on its contracts (replay.py)."""

import copy
import dataclasses
import json
import os
import re
import shutil
import subprocess

import pytest
from conftest import CC, HERE

from maid import contracts, origin, replay, report, spec
from maid import symex as sx
from maid.binary import open_binary
from maid.cli import main
from maid.db import connect
from maid.symex import C, X


def compiled(d, name, *flags):
    if shutil.which(CC) is None:
        pytest.skip("no C compiler")
    out = str(d / (name + ".bin"))
    subprocess.run([CC, *flags, "-o", out, os.path.join(HERE, "fixtures", name + ".c")], check=True)
    return out


@pytest.fixture(scope="module")
def ran(tmp_path_factory):
    d = tmp_path_factory.mktemp("spec")
    exe = compiled(d, "behaviour", "-O2", "-s")
    out = {}
    for how in ("on", "off"):
        assert main(["--no-confine", "run", exe, "--out", str(d / how), "--quiet", "--contracts", how]) == 0
        out[how] = str(d / how)
    return exe, out


def lines_of(path):
    with open(path) as f:
        return f.read()


def test_the_analysis_is_the_same_with_and_without_it(ran):
    """Computed facts reach no model: the tasks, their claims and every other record are what they were."""
    _, out = ran
    got = {}
    for how, d in out.items():
        con = connect(os.path.join(d, "maid.db"))
        got[how] = ([tuple(r) for r in con.execute("SELECT kind, key, state FROM tasks ORDER BY kind, key")],
                    sorted(c["claim"] for t in report.collect(con)["tasks"] for c in t["claims"]),
                    sorted(r["ev_id"] for r in con.execute("SELECT ev_id, tool FROM evidence") if r["tool"] not in (spec.TOOL, spec.CLI, origin.TOOL)
                           and r["tool"] != "note.write"))
        assert (spec.load(con) is None) == (how == "off")
    assert got["on"] == got["off"]


def test_the_report_shows_contracts_options_and_the_share_described(ran):
    _, out = ran
    md, js = lines_of(out["on"] + "/report.md"), json.loads(lines_of(out["on"] + "/report.json"))
    c = js["spec"]["counts"]
    assert c["contracts"] == c["functions"] > 3 and c["options_explained"] == c["options"] == 7
    assert not c["withheld"] and not c["rejected"], c
    assert f"| {c['options']} / {c['options']} (100%) |" in md and "## What its user meets" in md
    assert "**-l \\(takes a value\\)**" in md and "COUNT must be 1 or more" in md and "exit status 3" in md
    assert f"{c['functions']} functions, in [report-contracts.md]" in md
    side = lines_of(out["on"] + "/report-contracts.md")
    assert side.count("### ") == c["functions"] and 'getopt_long(arg1, arg2, "uno:l:sh"' in side
    for f in js["spec"]["functions"]:  # every citation opens
        assert f"0x{f['lo']:x}" in lines_of(f"{out['on']}/evidence/{f['ev'].replace(':', '_')}.txt")
    assert "What its user meets" not in lines_of(out["off"] + "/report.md") and not os.path.exists(out["off"] + "/report-contracts.md")


def test_an_older_run_gets_it_from_the_spec_command(ran, tmp_path, capsys):
    exe, out = ran
    db = str(tmp_path / "maid.db")
    shutil.copy(out["off"] + "/maid.db", db)
    assert spec.load(connect(db)) is None  # and the report above was made from it
    assert main(["--no-confine", "spec", exe, "--db", db]) == 0 and main(["--no-confine", "report", "--db", db, "--out", str(tmp_path)]) == 0
    assert "report-contracts.md" in lines_of(str(tmp_path / "report.md"))
    capsys.readouterr()
    assert main(["--no-confine", "spec", exe]) == 0
    text = capsys.readouterr().out
    assert "## Exit statuses" in text and "; contract of main" in text or "; contract of sub_" in text


def test_fewer_conditions_still_hold():
    line = 'call f(1), only when a == 1 and (b == 2 or c == 3 and d == 4) and e == 5'
    assert spec.shorter(line, 400) == line
    assert spec.shorter(line, 60) == "call f(1), only when a == 1 and more"
    assert spec.shorter(line, 70) == 'call f(1), only when a == 1 and (b == 2 or c == 3 and d == 4) and more'
    assert spec.shorter("call f(1), only when (a == 1 or b == 2)", 36) == "call f(1), only in some cases"


@pytest.mark.parametrize("opt", ["-O0", "-O2"])
def test_the_second_check_finds_planted_mistakes(tmp_path, opt):
    """Every contract fits the paths; one with a condition turned round or another value written or returned does
    not. Left out: a contract that says its own list is not whole (nothing can contradict that), a function with
    a loop (values that change are left open) and the start-up code, which hangs on a weak symbol."""
    b = open_binary(compiled(tmp_path, "contracts", opt, "-fPIC", "-shared", "-fno-inline"))
    p, cs = contracts.compute(b)
    walker = replay._Walker(b, max_paths=replay.PATHS, visits=2, max_steps=1500, budget=20_000)
    planted = caught = 0
    for c in cs:
        if c.words is None or c.part_of is not None:
            continue
        got = replay.check(p, c, walker)
        assert not got.wrong, got.wrong
        if not got.paths or c.words.x.body.loop or not c.full or c.name.endswith("_clones"):
            continue
        for k, f in enumerate(c.facts):
            worse = []
            if isinstance(f.value, X) and f.kind in ("return", "write"):
                worse.append(("value", sx.add(f.value, C(1, f.value.w))))
            if f.conds and isinstance(f.conds[-1][0], X) and f.kind != "local":
                worse.append(("conds", f.conds[:-1] + [(sx.lnot(f.conds[-1][0]), f.conds[-1][1])]))
            for name, v in worse:
                bad = copy.copy(c)
                bad.facts = [copy.copy(g) for g in c.facts]
                setattr(bad.facts[k], name, v)
                planted += 1
                caught += bool(replay.check(p, bad, walker).wrong)
    assert planted > 30 and caught / planted > 0.9, (caught, planted)


def test_go_code_gets_no_contract(tmp_path):
    """Go passes arguments in registers of its own: better nothing than arg1 (rdi)."""
    b = open_binary(compiled(tmp_path, "behaviour"))
    b.go_library = {0x1}
    s = spec.build(connect(":memory:"), b)
    assert s["contracts"] == 0 and sum(s["why_not"].values()) == s["functions"]


def test_a_line_the_validator_rejects_takes_the_word_of_completeness_with_it(tmp_path, monkeypatch):
    exe, con = compiled(tmp_path, "contracts", "-O1", "-shared", "-fPIC"), connect(":memory:")
    spec.build(con, open_binary(exe))
    was = {f["name"]: f for f in spec.load(con)["functions"]}["set_verbose"]
    assert was["full"] and any(ln.startswith("; nothing is left out") for ln in was["lines"])
    check = spec.Validator.check
    monkeypatch.setattr(spec.Validator, "check",
                        lambda self, c: dataclasses.replace(check(self, c), ok=False, errors=["no"]) if "writes limit" in c["claim"].replace("`", "") else check(self, c))
    s = spec.build(con, open_binary(exe))
    now = {f["name"]: f for f in spec.load(con)["functions"]}["set_verbose"]
    assert s["n_rejected"] and not any("writes limit" in ln or "nothing is left out" in ln for ln in now["lines"]), now
    assert any(ln.startswith("; 1 line left out") for ln in now["lines"]) and not now["full"] and not any(now["known"].values()), now


def test_a_list_cut_short_is_not_said_to_be_complete(tmp_path):
    if shutil.which(CC) is None:
        pytest.skip("no C compiler")
    src = tmp_path / "many.c"
    sets, calls = "".join(f"G[{3 * k}] = x + {k};\n" for k in range(90)), "".join(f'p("s{k}");\n' for k in range(120))
    src.write_text('#include <stdio.h>\nint G[400];\n__attribute__((noinline)) void p(const char *s) { puts(s); }\n'
                   f"__attribute__((noinline)) void many(int x) {{\n{sets}{calls}}}\nint main(int c, char **v) {{ many(c); return 0; }}\n")
    subprocess.run([CC, "-O1", "-o", str(tmp_path / "many"), str(src)], check=True)
    _, cs = contracts.compute(open_binary(str(tmp_path / "many")))
    c = next(c for c in cs if c.name == "many")
    assert len(c.lines) < 200 and any(re.match(r"; and \d+ more ", ln) for ln in c.lines), c.lines[-5:]
    assert not c.known["effects"] and not any("left out of" in ln and "effects" in ln for ln in c.lines), c.lines[-5:]


def test_the_report_is_there_when_the_contracts_fail_or_are_interrupted(tmp_path, monkeypatch, capsys):
    exe, there = compiled(tmp_path, "behaviour", "-O2", "-s"), []
    for k, how in enumerate((RuntimeError("broken"), KeyboardInterrupt())):
        def fail(*a, how=how, **kw):
            there.append(os.path.exists(tmp_path / str(k) / "report.md"))  # written before, whatever happens now
            raise how
        monkeypatch.setattr(spec, "describe", fail)
        assert main(["--no-confine", "run", exe, "--out", str(tmp_path / str(k)), "--quiet"]) == 0
        assert "contracts not computed" in capsys.readouterr().err and lines_of(tmp_path / str(k) / "report.md")
    assert there == [True, True]


def test_finding_out_what_never_returns_keeps_to_the_deadline(elf_pair, monkeypatch):
    """Each function's pointers come from one pass over the data; and no pass over the functions starts late."""
    b = open_binary(elf_pair[0] if isinstance(elf_pair, (tuple, list)) else elf_pair)
    p = contracts.Program(b)
    pointed = b.pointed_at()
    assert pointed and all(bool(b.pointer_slots(f.lo, 1)) == (f.lo in pointed) for f in p.funcs)
    late = contracts.Program(b, deadline=0.0)
    assert late.noreturn <= p.noreturn
