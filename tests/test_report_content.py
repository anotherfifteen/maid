"""Report content fixes from the real-tools bench (2026-12-20): wiring claims out of the summary,
C++ import names spelled out, functions near main read first, effects listed for the whole program."""

import shutil
import subprocess

import pytest
from conftest import CC

from maid import bottomup, effects
from maid.binary import Binary
from maid.glosses import import_note

SRC = r"""
#include <stdio.h>
#include <stdlib.h>
__attribute__((noinline)) int leaf(int x) { return x * 7 + 1; }
__attribute__((noinline)) int mid(int x) { return leaf(x) + 2; }
__attribute__((noinline)) int unused(int x) { return x - 3; }
int (*volatile keep)(int) = unused;
int main(int argc, char **argv) {
    FILE *f = fopen(argc > 1 ? argv[1] : "/dev/null", "r");
    char *buf = malloc(64);
    if (!f || !buf) exit(3);
    printf("%d\n", mid(fgetc(f)));
    free(buf);
    fclose(f);
    return 0;
}
"""


@pytest.fixture(scope="module")
def prog(tmp_path_factory):
    if shutil.which(CC) is None:
        pytest.skip("compiler not available")
    d = tmp_path_factory.mktemp("fx")
    (d / "p.c").write_text(SRC)
    exe = str(d / "p")
    subprocess.run([CC, "-O1", "-s", "-o", exe, str(d / "p.c")], check=True)
    return exe


def test_cxx_imports_are_spelled_out():
    assert import_note("_ZdlPvm@plt") == "{C++ operator delete(void*, unsigned long): frees memory allocated by operator new}"
    assert "allocates memory" in import_note("_Znwm@plt")
    assert import_note("_ZdlPvm") is None  # a local function that is merely called that: no claim on it


def test_wiring_claims_are_mechanical_purpose_is_not():
    for t in ("sub_4df0 is called by sub_4e20, sub_7f90.", "sub_31a0 is a wrapper that immediately jumps to fopen64@plt.",
              "sub_2800 is a wrapper that calls sub_e950 at 0x2808 and returns.", "It checks the stack canary on return."):
        assert bottomup.MECHANICAL.search(t), t
    for t in ("sub_74e20 acts as a wrapper that frees the buffer held in the structure and clears its fields.",
              "sub_1d80 parses one JSON value from the input."):
        assert not bottomup.MECHANICAL.search(t), t


def test_main_is_found_and_reading_goes_outward(prog):
    from maid.inventory import inventory
    b = Binary(prog)
    main = bottomup.main_of(b)
    assert main is not None
    funcs = [(it.lo, it.hi) for it in inventory(b) if it.kind == "func"]
    sw = b.sweep()
    d = bottomup.distances(main, bottomup.call_edges(sw, funcs), bottomup.ref_edges(sw, funcs))
    assert d[main] == 0 and sorted(d.values())[:3] == [0, 1, 2], d


def test_effects_scan_and_claims_in_a_run(prog, tmp_path):
    lines = "\n".join(effects.scan(Binary(prog)))
    for want in ("writes output: __printf_chk is called by" if "__printf_chk" in lines else "writes output: printf is called by", "opens, inspects or changes files: fopen is called by",
                 "allocates memory: malloc is called by", "ends or controls the process: exit is called by",
                 "reads input: fgetc is called by"):
        assert want in lines, lines
    assert "(main)" in lines
    from maid.board import Board
    from maid.coordinator import Coordinator
    from maid.heuristic import HeuristicModel
    from maid.report import collect, markdown
    c = Coordinator(str(tmp_path / "r.db"), Binary(prog), HeuristicModel(), log=lambda *_: None, timeout=300)
    c.run()
    bd = Board(c.con)
    roll = bd.find("rollup", "all")
    th = bd.thread(roll["id"])
    assert not [m for m in th if m["kind"] == "rejected"], [m["body"] for m in th if m["kind"] == "rejected"]
    kept = [m["body"]["claim"]["claim"] for m in th if m["kind"] == "claim"]
    assert any(k.startswith("The program writes output: it calls ") and "from main, " in k for k in kept), kept
    md = markdown(collect(c.con))
    assert "What it does to the outside, by the library calls its code makes:" in md


def test_a_tail_call_leads_on_from_main():
    """xxhsum's main is `jmp` to the real one (nerv, 2026-12-21): the reading order must follow it."""
    from maid.binary import Insn
    sweep = {".text": [Insn(0x10, 5, "jmp 0x40", "jmp", "jump", target=0x40),
                       Insn(0x40, 5, "call 0x80", "call", "call", target=0x80)]}
    funcs = [(0x10, 0x20), (0x40, 0x50), (0x80, 0x90)]
    d = bottomup.distances(0x10, bottomup.call_edges(sweep, funcs), bottomup.ref_edges(sweep, funcs))
    assert d == {0x10: 0, 0x40: 1, 0x80: 2}
