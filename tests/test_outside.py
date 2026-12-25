"""What a program does for its user (outside.py), checked by running the program: compiled here, stripped for maid."""

import os
import re
import shutil
import subprocess

import pytest
from conftest import CC, HERE

from maid import contracts, outside
from maid.binary import open_binary


@pytest.fixture(scope="module", params=["-O0", "-O1", "-O2", "-Os"])
def built(request, tmp_path_factory):
    if shutil.which(CC) is None:
        pytest.skip("no C compiler")
    d, out = tmp_path_factory.mktemp("outside"), {}
    for name in ("behaviour", "ownargs", "steps"):
        exe = str(d / name)
        subprocess.run([CC, request.param, "-o", exe, os.path.join(HERE, "fixtures", name + ".c")], check=True)
        subprocess.run(["strip", "-o", exe + ".strip", exe], check=True)
        b = open_binary(exe + ".strip")
        out[name] = exe, outside.compute(b, *contracts.compute(b))
    return out


def run(exe, *args, stdin="", env=None):
    r = subprocess.run([exe, *args], input=stdin, capture_output=True, text=True, timeout=10, env={"PATH": "/bin", **(env or {})})
    return r.returncode, r.stdout, r.stderr


def option(o, name):
    return next(x for x in o.options if name in x.names)


def test_every_exit_status_seen_is_listed_and_none_is_made_up(built, tmp_path):
    exe, o = built["behaviour"]
    seen = {run(exe, "-h")[0], run(exe, "-Z")[0], run(exe, "-l", "0")[0], run(exe, "/no/such")[0], run(exe, "-o", "/no/such/dir")[0]}
    assert seen == {0, 2, 3, 4, 5} == {s for s in o.exits if s >= 0}, "\n".join(o.lines)
    assert run(exe, stdin="a\n")[0] == 0 and run(exe)[0] == 1 and (-1 in o.exits or 1 in o.exits)  # copy(...) ? 0 : 1
    exe, o = built["ownargs"]
    seen = {run(exe, *a)[0] for a in ([], ["-q"], ["--width"], ["-z"], ["what"], ["add", "1"])}
    assert seen == {0, 6, 7, 8, 9} == {s for s in o.exits if s >= 0}, "\n".join(o.lines)


def test_messages_are_the_ones_printed_with_the_exit_status_that_follows(built):
    exe, o = built["behaviour"]
    text = "\n".join(o.lines)
    for args, said in ((["-l", "0"], "COUNT must be 1 or more"), (["/no/such"], "cannot open"), (["-o", "/no/such/dir"], "cannot write")):
        st, _, err = run(exe, *args)
        assert said in err
        assert any(said in m.text and (m.text.endswith(f"exit status {st}") or st == 4) for m in o.messages), text
    exe, o = built["ownargs"]
    for args, said in ((["--width"], "--width needs a value"), (["-z"], "unknown option %s"), (["what"], "unknown command %s")):
        st, _, err = run(exe, *args)
        assert re.fullmatch(said.replace("%s", r"\S+"), err.strip())
        assert any(m.text.startswith(f'message to stderr: "{said}') for m in o.messages), o.lines


def test_what_an_option_does_is_what_it_changes(built):
    exe, o = built["behaviour"]
    assert {n for x in o.options for n in x.names} >= {"-u", "-n", "-s", "--squeeze", "-l", "-o", "-h", "--verbose"}
    # -n: numbers, by way of a variable another function looks at
    assert run(exe, "-n", stdin="a\n")[1] == "1: a\n"
    n = option(o, "-n")
    assert any('"%d: "' in r.text and r.how.startswith("with") for r in n.decides), o.lines
    # `die(...); break;` leaves a jump nothing runs, which is no way into the loop: getopt's result stays known
    assert any(r.text.startswith("writes ") and r.text.endswith("= 1") for r in n.does), o.lines
    assert run(exe, "-u", stdin="ab\n")[1] == "AB\n"
    assert any("- 32" in r.text and r.how.startswith("with") for r in option(o, "-u").decides), o.lines
    assert "takes a value" in "\n".join(ln for ln in o.lines if ": -l" in ln) and option(o, "-l").value == "a value"
    assert "stop after COUNT lines" in option(o, "-l").help[0].text
    assert "with --verbose" in "\n".join(o.lines) and "%d lines" in "\n".join(r.text for r in option(o, "--verbose").decides)
    assert run(exe, "--verbose", stdin="a\n")[2] == "recase: 1 lines\n" == run(exe, stdin="a\n", env={"RECASE_VERBOSE": "1"})[2]
    assert any("RECASE_VERBOSE" in r.text for r in o.env)


def test_an_option_that_changes_a_variable_by_a_step(built):
    exe, o = built["steps"]
    base = set(run(exe)[1].split())
    words = ("quiet", "two", "four", "eight", "narrow", "three", "six", "more")
    for x in "qdfwtv":
        given, said = set(run(exe, f"-{x}")[1].split()), option(o, f"-{x}").decides
        for w in words:
            how = {r.how.split(" {")[0] for r in said if f'"{w}' in r.text}
            assert how == ({"with"} if w in given - base else {"not with"} if w in base - given else set()), (x, w, how, o.lines)
    both = {r.text: r.when for r in option(o, "-b").decides}  # it writes 2 or 0: neither is said to be what is left
    assert "level" not in both and all(both.get(f'call puts("{w}")', "only when") for w in ("quiet", "two")), (both, o.lines)


def test_a_program_that_reads_its_command_line_itself(built):
    exe, o = built["ownargs"]
    assert {n for x in o.options for n in x.names} >= {"--quiet", "-q", "--width"}, o.lines
    assert run(exe, "add", "1", "2")[1] == "sum: 3\n" and run(exe, "-q", "add", "1", "2")[1] == "3\n"
    # what the first word chooses is said of that word, and of no other
    add, rule = ("\n".join(r.text for r in option(o, f'the word "{w}"').does) for w in ("add", "rule"))
    assert "putc" in rule and "return 9" not in rule and "return 7" not in rule, o.lines
    assert ("strtol" in add or "call sub_" in add) and "putc" not in add, o.lines
    q = option(o, "--quiet")
    assert any('"sum: "' in r.text and r.how.startswith("not with") for r in q.decides), o.lines


def test_every_line_has_an_address(built):
    for _, o in built.values():
        assert o.lines
        for ln in o.lines:
            assert re.match(r"0x[0-9a-f]+: |; ", ln) and not re.search(r"[\x01-\x08]", ln), ln
