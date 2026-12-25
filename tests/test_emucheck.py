"""The gate for computed lines: what a contract, an option line or a named value says is held against the code.

Two checks, both on fixtures built here from this repository's own source:

- bench/emucheck.py runs every function in an emulator (Unicorn) on made-up arguments and memory, and fails a
  line that a run decides is wrong. Nothing of a fixture runs on the processor itself.
- bench/contractcheck.py holds the contracts of the stripped build against the debug information of its
  unstripped twin: how many arguments a function takes, and whether it returns anything.

The second half of this file puts back, one at a time, mistakes that computed lines have made (CHANGELOG,
"Fixed"), and expects the gate to fail: a gate that cannot fail on a known mistake checks nothing.
"""

import dataclasses
import gc
import os
import shutil
import subprocess
import sys

import pytest
from conftest import CC, HERE

from maid import contracts, dataflow, outside

sys.path.insert(0, os.path.join(HERE, "..", "bench"))

try:
    import unicorn  # noqa: F401
except ImportError:  # pragma: no cover - CI installs it; a machine without it skips, CI must not
    if os.environ.get("CI"):
        raise
    pytest.skip("needs unicorn (pip install -e '.[unicorn]')", allow_module_level=True)

import contractcheck  # noqa: E402
import emucheck  # noqa: E402

pytestmark = pytest.mark.skipif(shutil.which(CC) is None or shutil.which("strip") is None, reason="no C compiler")

PROGRAMS = ["attribution", "behaviour", "either", "given", "helps", "kept", "leftover", "letters", "moved", "oneof", "ownargs", "speaks", "stale", "steps",
            "tally", "wording"]
LIBRARIES = ["contracts", "hidden", "loops", "padding", "switches"]
OPTS = ["-O1", "-O2", "-Os"]
_built: dict[tuple[str, str], str] = {}


def build(name: str, opt: str, tmp: str) -> str:
    """Compiles a fixture with debug information and strips a copy: (path without .full / .strip)."""
    if (name, opt) not in _built:
        out = os.path.join(tmp, f"{name}{opt}")
        how = [] if name in PROGRAMS else ["-fPIC", "-shared", "-fno-inline", "-fno-semantic-interposition"]
        subprocess.run([CC, opt, "-g", *how, "-o", out + ".full", os.path.join(HERE, "fixtures", name + ".c")], check=True, stderr=subprocess.DEVNULL)
        subprocess.run(["strip", "-o", out + ".strip", out + ".full"], check=True)
        _built[name, opt] = out
    return _built[name, opt]


@pytest.fixture(scope="module")
def tmp(tmp_path_factory):
    return str(tmp_path_factory.mktemp("emucheck"))


@pytest.fixture(scope="module", autouse=True)
def room():
    """A test before this one may have run maid's command line in this process, and that caps the memory of the
    process it runs in (cli.py). The emulator reserves about a gigabyte for each run, most of it never touched,
    and stops the whole process when it cannot have it. The limit is put back as it was afterwards."""
    try:
        import resource
        soft, hard = resource.getrlimit(resource.RLIMIT_DATA)
        resource.setrlimit(resource.RLIMIT_DATA, (hard, hard))
    except (ImportError, ValueError, OSError):
        yield
        return
    yield
    gc.collect()  # an emulator not yet freed counts toward the limit that goes back on now
    resource.setrlimit(resource.RLIMIT_DATA, (soft, hard))


def wrong(path: str, runs: int = 8) -> list[str]:
    """The lines a run decided were wrong, as text."""
    r = emucheck.check_file(path, None, runs, set(), False)
    assert r["ran"], f"nothing of {path} ran"
    return [f"{b['kind']} in {b['func']} at {b['at']:#x}: {b['text'][:160]} | {b['what'][:160]}" for b in r["bad"]]


def disagree(out: str, what: str) -> list[str]:
    """Where the stripped build's contracts and the debug information differ about `what`."""
    _, bad = contractcheck.check((out + ".full", ".strip"))
    return [b for b in bad if b.startswith(what + ":")]


# ---------------------------------------------------------------- the gate
@pytest.mark.parametrize("opt", OPTS)
@pytest.mark.parametrize("name", PROGRAMS + LIBRARIES)
def test_no_computed_line_is_decided_wrong(name, opt, tmp):
    assert wrong(build(name, opt, tmp) + ".strip") == []


@pytest.mark.parametrize("opt", OPTS)
@pytest.mark.parametrize("name", [n for n in PROGRAMS + LIBRARIES if n != "hidden"])  # hidden.c reads a register its C does not declare
def test_arguments_and_results_agree_with_debug_information(name, opt, tmp):
    out = build(name, opt, tmp)
    assert disagree(out, "arguments") + disagree(out, "returns a value") + disagree(out, "returns nothing") == []


def test_the_emulator_reaches_what_it_is_there_to_check(tmp):
    """A gate that decides nothing would pass too: on the loop fixture it must decide results, sums and counts, the
    number of times round, first matches and named values."""
    rs = [emucheck.check_file(build("loops", opt, tmp) + ".strip", None, 16, set(), False) for opt in OPTS]
    r = rs[OPTS.index("-O2")]
    assert r["checked"]["result decided"] >= 40 and r["checked"]["value joined"] >= 1000 and r["returned"] >= 60
    assert all(sum(r["checked"].get(k, 0) for r in rs) >= n for k, n in (("tally", 20), ("times", 1), ("first", 20))), [r["checked"] for r in rs]


def test_a_run_gives_the_emulators_memory_back(tmp):
    """Each emulator reserves about a gigabyte of address space, and the binding frees it only when the object is
    collected. Kept until then, some twenty of them reach the limit that maid's command line puts on the memory of
    the process it runs in (as the tests that call it do), and the emulator stops the whole test run."""
    if not os.path.exists("/proc/self/status"):
        pytest.skip("reads /proc/self/status")

    def reserved() -> int:
        with open("/proc/self/status") as f:
            return next(int(ln.split()[1]) for ln in f if ln.startswith("VmData")) << 10

    path = build("loops", "-O1", tmp) + ".strip"
    gc.collect()
    gc.disable()
    try:
        before = reserved()
        r = emucheck.check_file(path, None, 8, set(), False)
        after = reserved()
    finally:
        gc.enable()
    runs = sum(r["ends"].values())
    assert runs >= 40 and after - before < 512 << 20, f"{runs} runs left {after - before >> 20} MiB reserved"


# ---------------------------------------------------------------- each known mistake, put back
def test_a_loop_value_taken_apart_fails_the_gate(tmp, monkeypatch):
    """A result that leaves a loop was given as what the ways bring to the loop's variable (0, v1 + 1), which is
    one time round off as a value of v1 now."""
    path = build("loops", "-O2", tmp) + ".strip"
    monkeypatch.setattr(dataflow.Flow, "_moved", lambda *a: False)
    assert any(w.startswith("result ") for w in wrong(path, 16))


def test_a_count_one_time_round_off_fails_the_gate(tmp, monkeypatch):
    """A result said to be a sum over the times round a loop, counted from the wrong side of the loop's own test."""
    paths = [build("loops", opt, tmp) + ".strip" for opt in OPTS]
    tally = contracts._Maker._tally

    def one_off(self, y, conds, only):
        got = tally(self, y, conds, only)
        return got and (got[0], dataclasses.replace(got[1], last=not got[1].last))

    monkeypatch.setattr(contracts._Maker, "_tally", one_off)
    assert any(w.startswith("tally ") for path in paths for w in wrong(path, 16))


def test_a_last_match_called_the_first_fails_the_gate(tmp, monkeypatch):
    """last_positive() goes on after a match. Said to stop at the first, that is wrong as soon as two match."""
    path = build("loops", "-O2", tmp) + ".strip"
    first = contracts._Maker._first

    def any_of_them(self, y, conds):
        got = first(self, y, conds)
        return got and (got[0], got[1], (got[2][0], []))  # nothing need hold: the first time round is the first

    monkeypatch.setattr(contracts._Maker, "_first", any_of_them)
    assert any(w.startswith("first ") for w in wrong(path, 16))


def test_an_option_line_for_what_also_runs_without_it_fails_the_gate(tmp, monkeypatch):
    """"with -f" on something the other way runs as well."""
    path = build("either", "-O2", tmp) + ".strip"
    compute = outside.compute

    def as_before(b, p, cs, deadline=None):
        beh = compute(b, p, cs, deadline)
        for o in beh.options:
            for r in o.decides:
                r.how = r.how.replace("depends on", "with", 1)
        return beh

    monkeypatch.setattr(outside, "compute", as_before)
    assert any(w.startswith("option ") for w in wrong(path, 200))


def test_a_switch_case_with_another_value_fails_the_gate(tmp, monkeypatch):
    """A case of a jump table said to be taken for a value it is not taken for."""
    path = build("switches", "-O2", tmp) + ".strip"
    switched = dataflow.Flow._switched

    def one_off(self, target, table):
        r = switched(self, target, table)
        return r and (r[0], r[1] + 1)

    monkeypatch.setattr(dataflow.Flow, "_switched", one_off)
    assert any(w.startswith(("cond ", "result ")) for w in wrong(path, 16))


@pytest.mark.skipif("gcc" not in CC, reason="gcc keeps the stack aligned with a push and a pop at -Os; clang does not")
def test_an_alignment_push_counted_as_an_argument_fails_the_gate(tmp, monkeypatch):
    """`push rdx ... pop rax` only aligns the stack."""
    out = build("padding", "-Os", tmp)
    monkeypatch.setattr(contracts, "_padding", lambda *a: False)
    assert disagree(out, "arguments")


def test_a_left_over_constant_called_a_result_fails_the_gate(tmp, monkeypatch):
    """"returns 0" for a function that returns nothing; the 0 was there for a store, and so is what tripled() stores."""
    outs = [build("leftover", opt, tmp) for opt in OPTS]
    assert not any(disagree(out, "returns a value") for out in outs)
    monkeypatch.setattr(contracts._Maker, "_made", lambda self: True)
    assert any(disagree(out, "returns a value") for out in outs)


@pytest.mark.skipif("clang" not in CC, reason="gcc writes the local again; clang keeps what it was and says so")
def test_a_local_written_below_the_address_given_fails_the_gate(tmp, monkeypatch):
    """before(b + 15) writes b[14]: what a function writes below the address it is given is not as it was."""
    path = build("given", "-O2", tmp) + ".strip"
    monkeypatch.setattr(dataflow, "_steps_back", lambda a: False)
    monkeypatch.setattr(contracts.Program, "_stepping", lambda self: {})
    assert any(w.startswith("result ") for w in wrong(path))


def test_a_result_wrong_in_its_upper_half_only_fails_the_gate(tmp, monkeypatch):
    """A long or a pointer is held against all eight bytes of rax, not the four of an int."""
    path = build("loops", "-O2", tmp) + ".strip"
    returns = contracts._Maker.returns

    def one_bit_off(self):
        returns(self)
        for f in self.c.facts:
            if f.kind == "return" and f.value is not None and f.value.w == 64:
                f.value = contracts.sx.add(f.value, contracts.sx.C(1 << 32, 64))

    monkeypatch.setattr(contracts._Maker, "returns", one_bit_off)
    assert any(w.startswith("result ") for w in wrong(path))
