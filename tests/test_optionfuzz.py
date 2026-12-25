"""Lines about options against what random programs print (bench/optionfuzz.py): a small fixed set of them."""

import os
import platform
import shutil
import sys

import pytest
from conftest import CC, HERE

sys.path.insert(0, os.path.join(HERE, "..", "bench"))
import optionfuzz  # noqa: E402

from maid.outside import Option, Row  # noqa: E402

RUNS = shutil.which(CC) and shutil.which("strip") and platform.system() == "Linux" and platform.machine() == "x86_64"


def line(how, text, when=""):
    return Row(0x1000, "main", text, when, 1, how)


def test_a_line_that_does_not_hold_is_seen():
    yes, no = 'call puts("w1")', 'call puts("w1" or "e1") is given "e1" as argument 1, not "w1"'
    held = lambda how, text, base, given, when="": [len(k) for k in optionfuzz.held(Option(["-x"], decides=[line(how, text, when)]), base, given)]
    assert held("with {}, through v", yes, set(), {"w1"}) == held("not with {}, through v", yes, {"w1"}, set()) == [0, 0]
    assert held("with {}, through v", yes, {"w1"}, {"w1"}) == held("not with {}, through v", yes, set(), {"w1"}) == [1, 0]
    assert held("changed by {}, through v", no, {"w1"}, {"e1"}) == [0, 0]
    assert held("changed by {}, through v", no, {"w1"}, {"w1"}) == [1, 0]
    # printed neither way: only when something else holds too, which the line has to say
    assert held("with {}, through v", yes, set(), set()) == [0, 1]
    assert held("with {}, through v", yes, set(), set(), ", only when getopt(arg1, arg2) == -1 and v2 != 0") == [0, 0]


@pytest.mark.skipif(not RUNS, reason="builds and runs x86-64 programs")
@pytest.mark.parametrize("seeds", [range(12), range(12, 24), (11360, 11845, 12369, 20427)], ids=["0-11", "12-23", "found"])
def test_no_line_about_an_option_is_wrong_in_random_programs(seeds):
    """The last four once had one: two variables that move together, one copied into another in a loop with an inner loop."""
    got = [optionfuzz.check((s, CC, level, "")) for s in seeds for level in optionfuzz.LEVELS]
    assert [(r["job"], r["wrong"]) for r in got if r["wrong"]] == []
    assert sum(r["told"] for r in got) > .5 * sum(r["of"] for r in got) > 0
