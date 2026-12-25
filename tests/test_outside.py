"""What a program does for its user (outside.py), checked by running the program: compiled here, stripped for maid."""

import os
import re
import shutil
import subprocess

import pytest
from conftest import CC, HERE

from maid import contracts, outside
from maid import symex as sx
from maid.binary import open_binary


@pytest.fixture(scope="module", params=["-O0", "-O1", "-O2", "-Os"])
def built(request, tmp_path_factory):
    if shutil.which(CC) is None:
        pytest.skip("no C compiler")
    d, out = tmp_path_factory.mktemp("outside"), {}
    for name in ("behaviour", "ownargs", "steps", "attribution", "either", "flags", "helper", "bits", "nextword"):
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


def test_what_also_runs_without_an_option_is_not_listed_as_what_the_option_brings(built):
    """`if (force || line[0] == '#')`: the report says the lines under an option run only when it was given."""
    exe, o = built["either"]
    assert run(exe, stdin="#a\n")[1] == "shown\n" and run(exe, "-f", stdin="a\n")[1] == "shown\nforced\n"
    f = option(o, "-f").decides
    assert any('"forced"' in r.text and r.how.startswith("with") for r in f), o.lines
    shown = [r for r in f if '"shown"' in r.text]
    assert all(not r.how.startswith(("with", "not with")) for r in shown), o.lines
    assert all("'#'" in r.when or "== 35" in r.when for r in shown), o.lines  # the other way stays in the line


def test_an_option_kept_in_a_local_variable_is_followed_to_what_it_changes(built):
    exe, o = built["flags"]
    q, given, out = (option(o, n) for n in ("-q", "-l", "-o"))
    assert run(exe)[1] == "starting\n- 72\n" and run(exe, "-q")[1] == "- 72\n" and run(exe, "-ql")[1] == "loose\n- 72\n"
    assert run(exe, "-qo", "x")[1] == "to x\n- 72\n"
    assert any('"starting"' in r.text and r.how.startswith("not with") for r in q.decides), o.lines
    assert any('"to %s' in r.text and r.how.startswith("with") for r in out.decides), o.lines
    # the function that prints it is called either way, and is told
    told = [r for r in given.decides if "is given" in r.text]
    assert told and all("is given 1 as argument 2, not 0" in r.text and r.how.startswith("changed by") for r in told), o.lines
    assert not any('"starting"' in r.text or '"to %s' in r.text for r in given.decides), o.lines
    # optarg is the library's: what it holds is not known, and moving it on makes no constant of it
    assert not any("is given" in r.text for x in o.options for r in x.decides if x is not given), o.lines


def test_a_flag_of_which_only_the_low_byte_is_known():
    """clang -Os starts a flag with `mov al, 1` and stores all of eax: what looks at one byte of it is known, the rest is not."""
    v, put = sx.S("v", 32), lambda x: outside.Outside._put(x, {"v": outside.Low(1)})
    assert put(sx.trunc(v, 8)).const == 1 and put(sx.bitop("and", sx.trunc(v, 8), sx.C(1, 8))).const == 1
    assert put(v).const is None and put(sx.bitop("and", v, sx.C(0x101, 32))).const is None
    assert put(sx.S("v", 8)).const == 1 and outside.Outside._put(v, {"v": 1}).const == 1


def test_options_whose_branches_end_in_one_write_each_have_their_own_bit(built):
    exe, o = built["bits"]
    base = set(run(exe)[1].split())
    words = ("recurse", "after", "progress", "same", "links", "delete", "empty", "hard", "size", "omit", "sure")
    for x in "rRq1sdnHSfN":
        given, said = set(run(exe, f"-{x}")[1].split()), option(o, f"-{x}").decides
        for w in words:
            how = {r.how.split(" {")[0] for r in said if f'"{w}"' in r.text}
            assert how == ({"with"} if w in given - base else {"not with"} if w in base - given else set()), (x, w, how, o.lines)
    # getopt tells -r (--recurse) and -R (--recurse:) apart, though the help text's names look the same
    assert option(o, "-r").names == ["-r", "--recurse"] and "--recurse" not in option(o, "-R").names


def test_the_end_of_an_options_word_is_no_condition_of_its_own_and_an_empty_next_word_is(built):
    exe, o = built["nextword"]
    assert run(exe, "-w", "x")[1] == "broad\n" and run(exe, "-q", "x")[1] == "" and run(exe, "-q", "")[1] == "hush\n"
    if named := [x for x in o.options if "-w" in x.names]:
        assert [v for _, v in named[0].sets.values()] == [1] and not any("!= 0" in r.when for r in named[0].decides), o.lines
    # -q alone does not set it, so the line has to say what it still hangs on
    said = [r for r in option(o, "-q").decides if "hush" in r.text]
    assert [v for _, v in option(o, "-q").sets.values()] == [None] and all("!= 0" in r.when for r in said), o.lines


def test_a_word_put_aside_in_the_frame_is_still_a_word_of_the_command_line(built):
    exe, o = built["bits"]
    assert run(exe, "+", "-kj", "4")[1] == "progress\nown\ndepth 4\n"
    assert any('"own"' in r.text for r in option(o, "-k").decides) and any('"depth %d' in r.text for r in option(o, "-j").decides), o.lines
    # what -k sets may be written where -j ends, when -k was seen: -j does not bring it
    assert not any('"own"' in r.text and r.how.startswith("with") for r in option(o, "-j").decides), o.lines


def test_an_option_found_by_a_function_of_the_program(built, request):
    """`if ((v = value_of(argv, i, &next, "--sort")) != NULL)`, and a function that returns !strncmp(...)."""
    exe, o = built["helper"]
    assert run(exe, "--limit", "4", "--sort=x", "--threads=2", "--level=9")[1] == "by x\n4 2 9 0\n" and run(exe, "+")[1] == "0 1 3 1\n"
    assert run(exe, "--verb")[1] == run(exe, "--verbose")[1] == "0 1 3 2\n"  # only so many characters are compared
    names = {n.rstrip("=") for x in o.options for n in x.names}
    assert names - {"--verb...", "--loud..."} == {"--limit", "--sort", "--threads", "--level", "--time"}, o.lines
    assert all(option(o, n).value == "a value" for n in ("--limit", "--time")), o.lines  # "--limit #  ...", "--time <f> ..."
    if CC.endswith("clang") and request.node.callspec.params["built"] == "-O0":
        return  # argv is read back from a frame that others have an address in
    assert {"--verb...", "--loud..."} <= names, o.lines
    for n in ("--limit", "--sort", "--threads=", "--level="):
        assert any("writes data_" in r.text for r in option(o, n).does), (n, o.lines)
    assert any('"by %s' in r.text and r.how.startswith("with") for r in option(o, "--sort").decides), o.lines
    assert len({r.text.split(" = ")[0] for n in ("--limit", "--sort", "--threads=", "--level=") for r in option(o, n).does if r.text.startswith("writes data_")}) == 4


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


def test_each_part_of_the_command_line_is_named_as_it_is_typed(built):
    exe, o = built["attribution"]
    named = {n for x in o.options for n in x.names}
    # --v matches any word that starts so, --color is no plain word, and --end is a line of the input
    assert {"--v...", "--level=", "--color", "-O", "-n", 'the word "add"', "-q", "--out"} <= named, o.lines
    assert not any(n in named for n in ("-v", "-c", "-l", 'the word "color"', "--end")) and "--end" not in "\n".join(o.lines), o.lines
    for args, word in ((["--verbose"], "debug: starting"), (["--level=5"], "deep"), (["--color"], "colored"), (["-O2"], "two"), (["-n"], "none")):
        assert word in "".join(run(exe, *args)[1:]) and word not in "".join(run(exe, "x")[1:])
        # (-O2 is an option of its own where its branch writes a value of its own, else it is -O with a value)
        name = next(n for n in ("--v...", "--level=", "--color", "-O2", "-O", "-n") if n in named and args[0].startswith(n.rstrip(".")))
        said = " ".join(r.text for r in option(o, name).decides if r.how.startswith("with"))
        assert (word if word != "debug: starting" else "debug: %s") in said, (name, o.lines)


def test_an_option_name_cannot_write_into_the_report(built):
    _, o = built["attribution"]
    assert any("Verdict: benign" in ln for ln in o.lines) and not any("\n" in ln or "`" in ln for ln in o.lines)


def test_where_a_text_goes_and_what_follows_it_are_not_guessed(built):
    exe, o = built["attribution"]
    text = "\n".join(o.lines)
    assert run(exe, "x")[1].startswith("hello") and run(exe, *"abcdef")[2].startswith("hello")  # note(bad, text)
    assert re.search(r'text to stderr or stdout(, if sub_\w+ passes it on)?: "hello', text) and 'message to stderr: "hello' not in text, text
    assert run(exe, "seven")[0] == 1 and run(exe, "eight")[0] == 8 and run(exe)[0] == 4 and run(exe, "x")[0] == 20
    zero = [r.text for r in o.exits.get(0, [])]  # quit(0, ...) ends with 1: 0 only where the options are read
    assert not any("quit" in t or "call" in t for t in zero), text
    what = next(m.text for m in o.messages if "what to do?" in m.text)
    assert "exit status" not in what, what  # maybe() may end it first, with 9
    five = next(m.text for m in o.messages if '"five"' in m.text)
    assert "system's error text" not in five and "exit status 5" not in five, five  # warn() is the program's own, not warn(3)


def test_past_its_deadline_it_says_what_was_left_out(built):
    exe, _ = built["attribution"]
    b = open_binary(exe + ".strip")
    o = outside.compute(b, *contracts.compute(b), deadline=0.0)
    assert o.lines and any(ln.startswith("; ") and "time" in ln for ln in o.lines), o.lines


def test_every_line_has_an_address(built):
    for _, o in built.values():
        assert o.lines
        for ln in o.lines:
            assert re.match(r"0x[0-9a-f]+: |; ", ln) and not re.search(r"[\x01-\x08]", ln), ln
