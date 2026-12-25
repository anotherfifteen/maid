"""Computed lines against runs of the code in maid's own interpreter (bench/runcheck.py): what a loop has moved on
from, what a call may change below the address it is given, and what is only left over in eax."""

import ctypes
import os
import platform
import shutil
import subprocess
import sys

import pytest
from conftest import CC, HERE

sys.path.insert(0, os.path.join(HERE, "..", "bench"))
import runcheck  # noqa: E402

from maid import contracts  # noqa: E402
from maid.binary import open_binary  # noqa: E402
from maid.dataflow import Flow  # noqa: E402

OPTS = ["-O0", "-O1", "-O2", "-Os"]


def build(tmp_path, name, opt, *more) -> str:
    if shutil.which(CC) is None:
        pytest.skip("no C compiler")
    out = str(tmp_path / name)
    subprocess.run([CC, opt, "-fno-inline", *more, "-o", out, os.path.join(HERE, "fixtures", name + ".c")], check=True)
    return out


def test_what_a_line_says_a_call_is_given_is_read_whole():
    given = lambda s: runcheck.told("call f(v1) is given " + s)
    assert given('0xffff as argument 2, not 0') == [(1, 0xFFFF, 0)] and given('-1 as argument 1, not 0x1f') == [(0, -1, 0x1F)]
    assert given('"a \\" b" as argument 1, not "c" and 3 as argument 2, not 4') == [(0, 'a \\" b', "c"), (1, 3, 4)]
    # an address by its name is no number, and neither is the end of the name
    assert given("&data_4020 as argument 2, not 0") == given("0 as argument 2, not &data_4020") == given("data_4020 as argument 2, not 0") == []


def of(path) -> dict:
    return {c.name: c for c in contracts.compute(open_binary(path))[1]}


@pytest.mark.parametrize("opt", OPTS)
def test_no_line_is_about_a_value_the_loop_has_moved_on_from(tmp_path, opt):
    """`last = i + 1` in a loop and `return last` after it: the result is not i + 1, i is another by then."""
    r = runcheck.check((build(tmp_path, "overtaken", opt), 40, ()))
    assert r["bad"] == []
    assert r["count"]["result"] > 200 and r["count"]["value"] > 20 and r["count"]["argument"] > 100  # it did check


@pytest.mark.parametrize("opt", OPTS)
def test_what_a_call_leaves_alone_is_still_there_after_it(tmp_path, opt):
    r = runcheck.check((build(tmp_path, "leftover", opt), 40, ()))
    assert r["bad"] == [] and r["count"]["result"] > 100


def test_the_check_sees_a_line_that_is_wrong(tmp_path, monkeypatch):
    path = build(tmp_path, "overtaken", "-O0")
    monkeypatch.setattr(Flow, "_moved", lambda *a: False)
    assert {b["kind"] for b in runcheck.check((path, 40, ()))["bad"]} == {"result"}


def test_the_check_sees_an_option_line_that_is_wrong(tmp_path, monkeypatch):
    path = build(tmp_path, "either", "-O1")
    good = runcheck.check((path, 40, ()))
    assert good["bad"] == [] and good["count"]["option line"] > 0
    real = runcheck.outside.compute

    def turned(*a):
        beh = real(*a)
        for o in beh.options:
            for row in o.decides:
                row.how = "with" + row.how[8:] if row.how.startswith("not with") else "not " + row.how if row.how.startswith("with") else row.how
        return beh
    monkeypatch.setattr(runcheck.outside, "compute", turned)
    assert "option" in {b["kind"] for b in runcheck.check((path, 40, ()))["bad"]}


@pytest.mark.parametrize("opt", OPTS)
def test_an_option_kept_in_a_register_is_checked_too(tmp_path, monkeypatch, opt):
    path = build(tmp_path, "flags", opt)
    good = runcheck.check((path, 100, ()))
    assert good["bad"] == [] and good["count"]["option line"] > 10
    real = runcheck.outside.compute

    def wrong(*a):
        beh = real(*a)
        for o in beh.options:
            for r in o.decides:
                r.text, r.how = r.text.replace("argument 2, not 0", "argument 2, not 7"), r.how.replace("not with", "with")
        return beh

    monkeypatch.setattr(runcheck.outside, "compute", wrong)
    bad = [b["text"] for b in runcheck.check((path, 100, ()))["bad"]]
    assert any("not 7" in t for t in bad) and any('"starting"' in t for t in bad) and len({t for t in bad}) == 2


@pytest.mark.parametrize("opt", OPTS)
@pytest.mark.parametrize("name", ["bits", "helper", "steps", "attribution"])
def test_no_line_about_an_option_is_wrong(tmp_path, name, opt):
    r = runcheck.check((build(tmp_path, name, opt), 100, ()))
    assert r["bad"] == [] and r["count"]["option line"] + r["count"]["argument"] > 100


@pytest.mark.parametrize("opt", OPTS)
def test_a_write_to_one_of_two_variables_is_said_of_each(tmp_path, opt):
    path = build(tmp_path, "oneof", opt)
    writes = [ln.split(": ", 1)[1] for ln in of(path)["mark"].outputs if "writes" in ln]
    assert sorted(writes) == ["writes first = arg2, only when arg1 == 3", "writes second = arg2, only when arg1 != 3"]
    assert runcheck.check((path, 40, ()))["bad"] == []


@pytest.mark.parametrize("opt", OPTS)
def test_a_call_may_change_what_lies_below_the_address_it_is_given(tmp_path, opt):
    """container_of: code with the address of a structure's member steps back to where the structure starts."""
    path = build(tmp_path, "below", opt, "-shared", "-fPIC", "-fno-semantic-interposition")
    by = of(path)
    for f in ("given", "given_on", "listed", "called"):
        assert by[f].outputs and "returns 1" not in by[f].outputs[0], (f, by[f].lines)
    if "gcc" in CC and opt != "-O0":  # where nothing steps back the value set before the call is still known
        assert by["whole"].outputs[0].endswith("returns 1"), by["whole"].lines
    if platform.machine() == "x86_64" and sys.platform == "linux":
        lib = ctypes.CDLL(path)
        lib.called.argtypes = [ctypes.c_void_p]
        assert [lib.given(), lib.given_on(), lib.listed(), lib.called(lib.mark), lib.whole()] == [5, 5, 2, 5, 1]


@pytest.mark.parametrize("opt", OPTS)
def test_what_is_left_in_eax_is_not_called_a_result(tmp_path, opt):
    by = of(build(tmp_path, "leftover", opt))
    for f in ("clear", "complain"):  # `xor eax, eax` for the zeros it stores; `or eax, -1` in a caller reads nothing
        assert not any(" returns " in t.split(";")[0] and "leaves" not in t for t in by[f].outputs[:1]), (f, by[f].lines)
    assert "returns -1" in " ".join(by["minus"].outputs) or "no result in eax is used" in by["minus"].outputs[0], by["minus"].lines


@pytest.mark.parametrize("opt", OPTS)
def test_arguments_on_the_stack_are_said_when_the_frame_is_shared(tmp_path, opt):
    if "clang" in CC and opt == "-O0":
        pytest.skip("stored as 4 bytes")
    by = of(build(tmp_path, "leftover", opt))
    assert any("nine(1, 2, 3, 4, 5, 6, 77, arg1, 99)" in t for t in by["hand_over"].lines), by["hand_over"].lines
