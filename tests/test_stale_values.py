"""Values that look settled and are not: a callee stores over a local, memory changes between two reads, a branch
moved to another section, a jump the compiler did not write. Each of these once gave a line, or a refutation, that
was false."""

import os
import shutil
import subprocess

import pytest
from asmcode import Asm, linked
from conftest import CC, HERE

from maid import argregs, morefacts, values
from maid import symex as sx
from maid.binary import Binary
from maid.claimcheck import Checker
from maid.db import connect
from maid.evidence import EvidenceStore
from maid.inventory import function_starting
from maid.tools import Tools

ALL = frozenset(range(6))


@pytest.fixture(scope="module", params=["-O1", "-O2"])
def built(request, tmp_path_factory):
    if shutil.which(CC) is None:
        pytest.skip(f"{CC} not available")
    exe = str(tmp_path_factory.mktemp("stale") / "stale")
    subprocess.run([CC, request.param, "-w", "-o", exe, os.path.join(HERE, "fixtures", "stale.c")], check=True)
    b = Binary(exe)
    return b, {v[0]: a for a, v in b.symbols.items()}


def returned(b, addr):
    """The values on the function's return line, or None when it has none."""
    lines, _ = values.render(b, function_starting(b, addr), sx.Executor(b))
    line = next((ln for ln in lines if ln.startswith("; eax when it returns")), None)
    return line and line.split(": ", 1)[1].split(" | ")


def test_what_a_callee_may_have_stored_is_not_the_old_value(built):
    b, syms = built
    for name, old in (("scan", "0"), ("use_out", "9"), ("clear", "rsi0")):
        assert old not in (returned(b, syms[name]) or []), name


def test_what_was_read_after_a_change_is_shown_as_the_place_it_came_from(built):
    b, syms = built
    assert returned(b, syms["scan"]) != ["0"] and any(v.endswith("] as it was when read") for v in returned(b, syms["scan"]))
    # two readings of one place in one value would look alike, and cancel: nothing is said of such a value
    c = Asm("mov rax, [rdi]; mov [rsi], rcx; sub rax, [rdi]; ret")
    (p,) = sx.Executor(c).run(0x1000, 0x1000, 0x1000 + len(c.code))
    assert sx.placed(p.ret, p.later) == (p.ret, False) and p.ret.opaque
    c = Asm("mov rax, [rdi]; mov [rsi], rcx; mov rax, [rdi]; add rax, 3; ret")
    (p,) = sx.Executor(c).run(0x1000, 0x1000, 0x1000 + len(c.code))
    value, later = sx.placed(p.ret, p.later)
    assert p.ret.opaque and later and sx.show(value) == "[rdi0]+3"


def test_a_branch_in_another_section_is_part_of_the_function(built):
    b, syms = built
    ways = returned(b, syms["far_branch"])
    assert ways is not None and len(ways) == 2 and "5" in ways, ways  # the jump out of line was a "tail call"


def test_a_claim_about_what_the_code_does_not_settle_is_not_refuted(built):
    b, syms = built
    ck = Checker(b)

    def verdict(name, claim):
        f = function_starting(b, syms[name])
        task = {"id": 1, "kind": "func", "lo": f.lo, "hi": f.hi, "payload": {}}
        return ck.check({"claim": f"sub_{f.lo:x} {claim}"}, task).result
    # all true: the variable holds 1234, the string says 77
    assert verdict("read_setting", "returns 1234 if rdi is zero.") != "refuted"
    assert verdict("scan_if", "returns 77 if rdi is zero.") != "refuted"
    assert verdict("calc", "for case 2 returns the negated second argument.") != "refuted"
    assert verdict("read_setting", "returns 9 if rdi is 1.") == "proved"  # this path does settle it
    assert verdict("read_setting", "returns 9 if rdi is zero.") == "refuted"
    assert verdict("late", "returns 0 if edi is over 1000.") == "refuted"  # 1 then, whatever the other path reads


def _ends(text):
    c = Asm(text)
    return sx.Executor(c).run(0x1000, 0x1000, 0x1000 + len(c.code))


def test_two_reads_of_memory_are_one_value_only_when_nothing_lies_between():
    def difference(between):
        (p,) = _ends(f"mov rax, [rdi]; {between}; sub rax, [rdi]; ret")
        return sx.show(p.ret)
    assert difference("mov ecx, 1") == "0"
    assert difference("mov [rsi], rcx") != "0" and difference("mov eax, eax; mov [rdi+4], ecx") != "0"
    assert difference("push rdi; call .+0x100; pop rdi") != "0"


def test_string_and_count_instructions():
    def ret(text):
        (p,) = _ends(text)
        return p.ret
    fill = "mov r8, rdi; mov qword ptr [rdi-8], 5; mov ecx, 2; xor eax, eax; {} rep stosq; cld; mov rax, [r8-8]; ret"
    assert sx.show(ret(fill.format(""))) == "5"
    assert sx.show(ret(fill.format("std;"))) != "5"  # it goes down from rdi
    # loop takes one from rcx and goes on until it is 0
    ends = {sx.show(p.ret) for p in _ends("mov ecx, 2; xor eax, eax; 1: add eax, 3; loop 1b; ret") if p.end == "ret"}
    assert ends == {"6"}


def test_jumps_a_compiler_does_not_write(tmp_path):
    b, at = linked(str(tmp_path), {
        "start": "call last; call target; call ret_to; call slot; call kept; call twice; hlt",
        "last": "1: dec edi; jne 1b",  # runs on into the next function
        "target": "mov rax, rsi; add rax, rdx; ret",
        "ret_to": "lea rax, [rip+target]; push rax; ret",
        "slot": "sub rsp, 8; mov rax, [rip+target]; mov [rsp], rax; ret",
        "kept": "push rbx; mov eax, edi; pop rbx; ret",  # an ordinary push and pop beside a ret
        "twice": "mov eax, 7; push rbx; cpuid; mov eax, ebx; pop rbx; ret"})  # cpuid reads ecx for some eax
    assert argregs.taken(b, at["last"]) >= {0, 1, 2}
    for name in ("ret_to", "slot"):  # `ret` goes to what was pushed: nobody knows what that reads
        assert argregs.taken(b, at[name]) in (None, ALL) and argregs.exact(b, at[name]) is None, name
    assert argregs.exact(b, at["kept"]) == {0}
    assert 3 in argregs.taken(b, at["twice"])


def test_a_call_through_a_table_of_functions_may_read_every_register(built):
    b, syms = built
    if shutil.which("strip") is None:
        pytest.skip("strip not available")
    bare = b.path + ".bare"
    subprocess.run(["strip", "-o", bare, b.path], check=True)
    # `return table[k](a, b, c)` is a jump. With no symbols to say that it goes to functions it is read as a
    # switch, and the callees' three arguments were left out of the note
    assert {0, 1, 2, 3} <= (argregs.taken(Binary(bare), syms["pick"]) or ALL)


def test_a_jump_the_linker_fills_in_goes_somewhere_unknown(tmp_path):
    b, at = linked(str(tmp_path), {"guard": "cmp ecx, 3; ja 1f; jmp outside; 1: xor eax, eax; ret"}, obj=True)
    assert (argregs.taken(b, at["guard"]) or ALL) >= {0, 1, 2, 3} and argregs.exact(b, at["guard"]) is None
    ways = returned(b, at["guard"])
    assert ways is None or any("ret@" in w for w in ways), ways  # it read "0", as if the jump were not there


def test_argument_questions_on_hostile_code_end(tmp_path, monkeypatch):
    """Many functions that all call each other: the answer is "not known", soon, instead of a long wait."""
    monkeypatch.setattr(argregs, "MAX_WORK", 60)
    n = 40
    b, at = linked(str(tmp_path), {f"f{i}": "; ".join(f"call f{(i * k + 1) % n}" for k in range(1, 6)) + "; ret"
                                   for i in range(n)})
    assert argregs.taken(b, at["f0"]) is None and argregs.exact(b, at["f0"]) is None


def test_a_far_jump_has_no_target_to_look_up(tmp_path):
    b, at = linked(str(tmp_path), {"start": "call gate; hlt",
                                   "gate": "test eax, eax; je 1f; .byte 0xff, 0x2f; 1: ret"})  # jmp far [rdi]
    store = EvidenceStore(connect(":memory:"), b.sha256)
    assert "if (eax == 0) goto" in store.get(Tools(b, store).cfg_view(at["gate"]))["text"]
    assert argregs.exact(b, at["gate"]) is None and not morefacts.no_return(b) & {at["gate"]}
