"""The computed record for one part of a long function (values.part_lines, `--values on`)."""

from __future__ import annotations

import re
import shutil
import subprocess

import pytest

from conftest import CC
from maid import cfg, chunks, symex, values
from maid.agent import shown_addrs, shown_evidence
from maid.binary import Binary
from maid.db import connect, set_meta
from maid.evidence import EvidenceStore
from maid.glosses import arity
from maid.inventory import Item, inventory
from maid.roles import make_context
from maid.tools import Tools

SRC = r"""
#include <stdio.h>
#include <string.h>
int handle(int argc, char **argv, FILE *out) {
    int total = 0;
    size_t n = strlen(argv[0]);
    if (n > 100) goto end;
""" + "".join(f'    if (argc > {k} && strcmp(argv[{k % 3}], "opt{k}") == 0) {{ total += {k}; fprintf(out, "{k} %d\\n", total); }}\n'
              for k in range(60)) + r"""
end:
    fclose(out);
    return total + (int)n;
}
int main(int argc, char **argv) { return handle(argc, argv, stdout) > 5; }
"""


@pytest.fixture(scope="module")
def parts(tmp_path_factory):
    if shutil.which(CC) is None:
        pytest.skip(f"{CC} not available")
    d = tmp_path_factory.mktemp("part")
    (d / "p.c").write_text(SRC)
    subprocess.run([CC, "-O1", "-fno-inline", "-o", str(d / "p"), str(d / "p.c")], check=True)
    b = Binary(str(d / "p"))
    f = max((i for i in inventory(b) if i.kind == "func"), key=lambda i: i.hi - i.lo)
    return b, f, chunks.plan(b, f.lo, f.hi), d


def _tools(b, d, name, on="on"):
    con = connect(str(d / f"{name}.db"))
    set_meta(con, "values", on)
    return Tools(b, EvidenceStore(con, b.sha256))


def test_each_part_gets_only_its_own_calls_and_branches(parts):
    b, f, ps, d = parts
    assert len(ps) >= 3
    tools = _tools(b, d, "own")
    for lo, hi in ps:
        rec = tools.store.get(tools.part_view(f.lo, lo, hi))
        assert (rec["lo"], rec["hi"]) == (lo, hi) and len(rec["text"]) <= values.PART_CHARS + 60
        body = rec["text"].split("; its blocks and branches, and the values its calls receive:")[1]
        for ln in body.splitlines():
            if m := re.match(r"(0x[0-9a-f]+):", ln):
                assert lo <= int(m[1], 16) < hi, ln


def test_a_part_is_told_which_outside_branch_leads_into_it(parts):
    b, f, ps, d = parts
    tools = _tools(b, d, "into")
    far = 0
    for lo, hi in ps[1:]:
        head = tools.store.get(tools.part_view(f.lo, lo, hi))["text"].split("; its blocks and branches, and the values its calls receive:")[0]
        outside = [int(m, 16) for m in re.findall(r"^(0x[0-9a-f]+): (?:if|goto)", head, re.M)]
        assert all(not lo <= a < hi for a in outside)
        assert not outside or "lead into this part" in head
        far += any(ps[0][0] <= a < ps[0][1] for a in outside)
    assert far  # `if (n > 100) goto end` leaves the first part for a later one


def _flow(b, lo, hi, *starts):
    f = Item("func", lo, hi, "f", ".text", "test")
    return values.flow_values(b, f, cfg.build(b, lo, hi, b.name_of, None), frozenset(starts))


def test_entry_values_hold_on_every_path(parts):
    b, f, ps, _ = parts
    got = _flow(b, f.lo, f.hi, ps[1][0])[0][ps[1][0]]
    assert "rsi0" in {symex.show(v) for v in got.values()}  # argv is kept in one register for the whole function
    # `total` is 0 or a sum by now: following a capped number of paths sees only the 0
    assert not any(v.const is not None for v in got.values())


def test_a_register_a_call_may_overwrite_is_not_reported(parts):
    b, f, _, _ = parts
    after = next(i.end for i in b.decode(f.lo, f.hi) if i.flow == "call")  # after strlen(argv[0])
    got = _flow(b, f.lo, f.hi, after)[0][after]
    assert symex.show(got["rax"]).startswith("ret@")
    assert not {"rdi", "rsi", "rcx", "rdx"} & set(got)


def test_known_imports_list_the_arguments_they_take_and_no_more(parts):
    b, f, _, d = parts
    assert (arity("strcmp@plt"), arity("fclose"), arity("printf"), arity("sub_1170"), arity("mmap"), arity("open")) == (2, 1, None, None, 6, 2)
    lines, _ = values.render(b, f, symex.Executor(b))
    cmp_lines = [ln for ln in lines if "call strcmp" in ln]
    assert cmp_lines and all("3rd" not in ln and "4th" not in ln for ln in cmp_lines)


def test_a_part_task_holds_the_record_only_when_the_run_asks_and_still_shows_its_code(parts):
    b, f, ps, d = parts
    lo, hi = ps[1]
    task = {"id": 1, "kind": "chunk", "key": "k", "lo": lo, "hi": hi, "attempts": 1,
            "payload": {"name": "x", "section": ".text", "func": f"{f.lo:#x}", "part": 2, "parts": len(ps)}}
    for on in ("off", "on"):
        tools = _tools(b, d, f"task{on}", on)
        ctx = make_context(tools, task)
        assert ("values.view" in {tools.store.get(e)["tool"] for e in ctx.evidence}) == (on == "on")
        shown, _ = shown_evidence(ctx)
        assert shown_addrs(ctx, shown) == {i.addr for i in b.decode(lo, hi)}  # the record pushes no code out


def _entry(tmp_path, body, after="away: ret\n"):
    """What flow_values gives at the label `here` of a function written in assembly."""
    if shutil.which(CC) is None:
        pytest.skip(f"{CC} not available")
    (tmp_path / "a.s").write_text(".intel_syntax noprefix\n.text\n.globl _start\n.globl here\n.type _start, @function\n"
                                  ".type here, @function\n_start:\n" + body + "\n.globl stop\n.type stop, @function\nstop: ret\n.size _start, stop-_start\n" + after +
                                  '.section .note.GNU-stack,"",@progbits\n')
    subprocess.run([CC, "-nostdlib", "-static", "-o", str(tmp_path / "a"), str(tmp_path / "a.s")], check=True)
    b = Binary(str(tmp_path / "a"))
    at = {n: a for a, (n, _) in b.symbols.items()}
    return _flow(b, at["_start"], at["stop"], at["here"])[0].get(at["here"])


def test_a_write_to_part_of_a_register_keeps_its_other_bytes(tmp_path):
    got = _entry(tmp_path, "mov rax, 0x123400\nmov al, 1\nmov rbx, 0x5600\nmov bh, 7\nhere: ret\n")
    assert (symex.show(got["rax"]), symex.show(got["rbx"])) == ("0x123401", "0x700")


def test_a_register_an_unmodelled_instruction_changed_does_not_keep_its_old_value(tmp_path):
    got = _entry(tmp_path, "mov rbx, 5\nmov r12, 6\ncpuid\nhere: ret\n")
    assert "rbx" not in got and symex.show(got["r12"]) == "6"


def test_a_part_that_starts_in_a_loop_does_not_report_the_first_round(tmp_path):
    got = _entry(tmp_path, "mov r12, 6\nxor ebx, ebx\nhere: inc rbx\ncmp rbx, rdi\njne here\nret\n")
    assert "rbx" not in got and symex.show(got["r12"]) == "6"


def test_a_register_two_branches_set_differently_is_not_reported(tmp_path):
    got = _entry(tmp_path, "mov r12, 6\nmov ebx, 1\ntest rdi, rdi\nje here\nmov ebx, 2\nhere: ret\n")
    assert "rbx" not in got and symex.show(got["r12"]) == "6"


def test_nothing_is_said_when_a_jump_could_land_anywhere(tmp_path):
    assert _entry(tmp_path, "mov r12, 6\ntest rdi, rdi\nje here\njmp [rsi+rdi*8]\nhere: ret\n") is None


def test_every_part_gets_the_calls_and_branches_in_it_however_long_the_function(parts):
    b, f, ps, d = parts
    calls = _flow(b, f.lo, f.hi)[1]
    assert len(calls) > values.MAX_LINES  # more than one values.view of the function shows
    tools = _tools(b, d, "late")
    for lo, hi in ps[len(ps) // 2:]:
        text = tools.store.get(tools.part_view(f.lo, lo, hi))["text"]
        assert any(ln in text for a, ln in calls.items() if lo <= a < hi)
        assert re.search(r"^0x[0-9a-f]+: if \(", text, re.M)
    assert len(cfg.build(b, f.lo, f.hi, None, None)) >= len(cfg.build(b, f.lo, f.hi))


def test_two_reads_of_one_address_are_two_values(tmp_path):
    # rbx is 7 minus what was there before, not 0
    got = _entry(tmp_path, "mov rax, [rdi]\nmov qword ptr [rdi], 7\njmp next\nnext: mov rbx, [rdi]\nmov r12, rbx\n"
                           "sub rbx, rax\nhere: ret\n")
    assert symex.show(got["r12"]).startswith("[rdi0]@0x") and symex.show(got["rbx"]) != "0"


def test_a_stack_slot_is_not_trusted_after_a_call(tmp_path):
    got = _entry(tmp_path, "sub rsp, 24\nmov qword ptr [rsp+8], 5\nmov r12, [rsp+8]\nlea rdi, [rsp+8]\ncall stop\n"
                           "mov rbx, [rsp+8]\nhere: ret\n")
    assert symex.show(got["r12"]) == "5" and symex.show(got["rbx"]).startswith("[rsp0")


def test_a_value_kept_from_the_last_round_of_a_loop_is_not_this_rounds(tmp_path):
    got = _entry(tmp_path, "xor eax, eax\nmov r12, 6\nagain: mov rbx, rax\nmov rax, [rdi]\nsub rbx, rax\nhere: dec rsi\n"
                           "jne again\nret\n")
    assert "rbx" not in got and symex.show(got["rax"]).startswith("[rdi0]@0x")


def test_a_value_read_through_part_of_an_argument_still_comes_from_it(parts, tmp_path):
    (tmp_path / "t.c").write_text("extern int puts(const char *); char *t[9]; int f(unsigned k, char ***p) { puts(t[k]); "
                                  "return puts(**p); }\nint main(int c, char **v) { return f(c, &v); }\n")
    subprocess.run([CC, "-O1", "-fno-inline", "-fno-pie", "-no-pie", "-o", str(tmp_path / "t"), str(tmp_path / "t.c")], check=True)
    b = Binary(str(tmp_path / "t"))
    lo, size = next((a, z) for a, (n, z) in b.symbols.items() if n == "f")
    lines = [ln for ln in _flow(b, lo, lo + size)[1].values() if "call puts" in ln]
    assert "edi0" in lines[0] and "from this function's 1st argument" in lines[0]
    assert "from this function's 2nd argument" in lines[1]  # through two reads


def test_nothing_is_said_when_a_switch_table_has_no_bound(tmp_path):
    body = ("mov r12, 6\ntest rsi, rsi\nje here\njmp [t+rdi*8]\none: mov r12, 7\njmp here\ntwo: mov r12, 6\nhere: ret\n"
            ".section .rodata\n.align 8\nt: .quad one, two, one, two, two, one\n.text\n")
    assert _entry(tmp_path, body) is None
    b = Binary(str(tmp_path / "a"))
    assert cfg._switches(b) and not b.jump_tables()  # the table was read, without a bound


def test_code_moved_out_of_the_function_that_jumps_back_in_is_an_arrival_too(tmp_path):
    # as gcc does with an unlikely block (f.cold): it sets r12 to something else and comes back
    body = "mov r12, 6\ntest rsi, rsi\nje away\nnop\nhere: mov rbx, 5\nret\n"
    assert symex.show(_entry(tmp_path, body)["r12"]) == "6"
    assert "r12" not in _entry(tmp_path, body, "away: mov r12, 7\njmp here\n")


def test_a_loop_only_outside_code_enters_counts_as_an_arrival(tmp_path):
    body = "mov r12, 6\njmp here\nloop: mov r12, 7\ndec rsi\njne loop\nhere: mov rbx, 5\nret\n"
    assert "r12" not in _entry(tmp_path, body, "away: jmp loop\n")


def test_flags_from_before_an_outside_arrival_do_not_decide_a_value(tmp_path):
    body = "xor eax, eax\nshared: mov ebx, 0\nsete bl\nhere: ret\n"
    assert symex.show(_entry(tmp_path, body)["rbx"]) == "1"
    assert "rbx" not in _entry(tmp_path, body, "away: jmp shared\n")
