"""Values that look settled and are not: a callee stores over a local, memory changes between two reads, a branch
moved to another section, a jump the compiler did not write. Each of these once gave a line, or a refutation, that
was false."""

import os
import shutil
import subprocess

import pytest
from asmcode import Asm, linked
from conftest import CC, HERE

from maid import argregs, glosses, morefacts, values
from maid import symex as sx
from maid.binary import Binary, caught_calls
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


@pytest.mark.parametrize("opt", ["-O0", "-O1", "-O2"])
def test_a_local_whose_address_was_given_away_is_not_what_was_stored(opt, tmp_path):
    if shutil.which(CC) is None:
        pytest.skip(f"{CC} not available")
    exe = str(tmp_path / "given")
    subprocess.run([CC, opt, "-w", "-o", exe, os.path.join(HERE, "fixtures", "given.c")], check=True)
    b = Binary(exe)
    syms = {v[0]: a for a, v in b.symbols.items()}
    # what each would return if nothing but its own stores counted; it returns something else
    for name, old in (("two", "3"), ("lower", "0x78 = 120"), ("around", "7"), ("other_name", "4"), ("wide", "0x3f = 63"), ("why", "0"), ("nested", "1")):
        ways = returned(b, syms[name]) or []
        assert not {old, old.split(" = ")[0]} & set(ways), (name, ways)
    assert len(returned(b, syms["found"])) == 2  # 'a' where strchr found nothing, else what is there by then
    assert returned(b, syms["minus_one"]) == ["-1"]  # `or eax, -1` at some levels


@pytest.mark.parametrize("cxx", ["g++", "clang++"])
def test_a_caught_exception_is_a_way_on(cxx, tmp_path):
    if shutil.which(cxx) is None:
        pytest.skip(f"{cxx} not available")
    exe = str(tmp_path / "caught")
    if subprocess.run([cxx, "-O2", "-o", exe, os.path.join(HERE, "fixtures", "caught.cpp")], capture_output=True).returncode:
        pytest.skip(f"{cxx} has no C++ library")
    b = Binary(exe)
    syms = {v[0]: a for a, v in b.symbols.items()}
    catches = {n for n in ("answer", "swallow", "after", "cleans", "always") for f in [function_starting(b, syms[n])]
               if any(b.caught(i.addr) for i in b.decode(f.lo, f.hi) if i.flow == "call")}
    assert catches == {"answer", "swallow"}
    # swallow ends in a handler, where no jump leads: held not to return, it cut the way with 3 out of `after`
    never = morefacts.no_return(b)
    assert syms["always"] in never and syms["swallow"] not in never
    assert set(returned(b, syms["after"])) == {"3", "4"} and returned(b, syms["cleans"]) == ["6"]
    assert returned(b, syms["answer"]) is None  # 1, or what the handler gives
    f = function_starting(b, syms["answer"])
    said = Checker(b).check({"claim": f"sub_{f.lo:x} always returns 1."}, {"id": 1, "kind": "func", "lo": f.lo, "hi": f.hi, "payload": {}})
    assert said.result != "proved"


def test_exception_tables_that_cannot_be_read():
    # no landing-pad base, no types; calls at 0x10 (action 1, a handler), 0x20 (action 0, only a cleanup), 0x30 (no pad)
    table = bytes([0xFF, 0x00, 0x20, 0x01, 12, 0x10, 5, 0x40, 1, 0x20, 5, 0x50, 0, 0x30, 5, 0, 0, 1, 0]) + bytes(8)
    assert caught_calls(table, 0x1000, 0x100, 64) == [(0x1010, 0x1015)]
    for bad in (b"", table[:3], table[:9], b"\xff\xff\x01\xff\xff\xff\xff\xff", bytes([0xFF, 0xFF, 0x77]) + table[3:]):
        assert caught_calls(bad, 0x1000, 0x100, 64) == [(0x1000, 0x1100)], bad  # any call may be caught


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
    # a switch from case 3: each case was tied to the number three lower, which its own range check rules out
    assert verdict("route", "returns 44 if rdi is 6.") == "proved" and verdict("route", "returns 44 if rdi is 3.") == "refuted"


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


def test_what_a_conditional_move_keeps_is_not_seen_to_be_an_argument(tmp_path):
    """gcc -O2 merges a variable that a loop may never set: `cmovs ecx, eax` keeps an ecx nobody passed."""
    b, at = linked(str(tmp_path), {
        "start": "call last; call larger; hlt",
        "last": "1: mov eax, [rdi]; test eax, eax; cmovs ecx, eax; add rdi, 4; test eax, eax; jne 1b; mov eax, ecx; ret",
        "larger": "cmp edi, esi; mov eax, esi; cmovge eax, edi; ret"})
    assert argregs.taken(b, at["last"]) == {0, 3} and argregs.exact(b, at["last"]) is None
    assert argregs.exact(b, at["larger"]) == {0, 1}


def test_a_call_that_drops_its_return_address_is_a_jump(tmp_path):
    """gcc's and clang's retpoline: `call 2f; 1: pause; lfence; jmp 1b; 2: mov [rsp], rax; ret` goes to rax."""
    thunk = "call 2f; 1: pause; lfence; jmp 1b; 2: mov [rsp], rax; ret"
    b, at = linked(str(tmp_path), {
        "start": "call by; call uses; hlt",
        "by": "mov rax, rdi; mov rdi, rsi; mov rsi, rdx; jmp thunk",
        "uses": "push rbx; mov rax, rdi; call thunk; add rax, 1; pop rbx; ret",
        "thunk": thunk})
    assert not morefacts.no_return(b) & {at["by"], at["uses"], at["thunk"]}
    assert returned(b, at["uses"]) not in (None, [])
    assert argregs.exact(b, at["by"]) is None and (argregs.taken(b, at["by"]) or ALL) == ALL


def test_a_value_on_the_stack_may_be_an_argument(tmp_path):
    b, at = linked(str(tmp_path), {
        "start": "call seventh; call kept; hlt",
        "seventh": "mov rdi, [rsp+8]; sub rsp, 8; call uses; add rsp, 8; ret",
        # the second argument is put into the frame, other code gets an address in it, and it is read back
        "kept": "sub rsp, 24; mov [rsp+8], rsi; mov rdi, rsp; call uses; mov rdi, [rsp+8]; call uses; add rsp, 24; ret",
        "uses": "mov rax, [rdi]; ret"})

    def given(name):
        lines, _ = values.render(b, function_starting(b, at[name]), sx.Executor(b))
        return [ln.split("  ; ")[1] for ln in lines if ": call " in ln]
    assert given("seventh") == ["{1st rdi = [rsp0+8]: passed to this function on the stack}"]
    assert given("kept") == ["{1st rdi = rsp0-0x18: a buffer in this function's stack frame}", "{1st rdi = [rsp0-0x10] as it was when read}"]


CODE32 = """
struct s { int a, b; };
int g[2];
__attribute__((noinline)) int bump(struct s *p) { p->b++; return p->a; }
int args(int x, int y) { bump((struct s *)g); return x - y; }
int local(int x) { struct s v = {x, 3}; bump(&v); return v.b; }
int member(struct s **p) { int a = (*p)->b; bump(*p); return (*p)->b - a; }
int route(int a, int b) {
    switch (a) { case 3: return 11; case 4: return b * 22; case 5: return b + 33; case 6: return 44; case 7: return b ^ 55; case 8: return 66; }
    return b;
}
int main(void) { return 0; }
"""


@pytest.mark.parametrize("pic", ["-fPIC", "-fno-pic"])
def test_32_bit_arguments_are_in_the_frame_and_what_they_point_to_is_not(pic, tmp_path):
    (tmp_path / "a.c").write_text(CODE32)
    exe = str(tmp_path / "a")
    if shutil.which(CC) is None or subprocess.run([CC, "-m32", "-O1", pic, "-shared" if pic == "-fPIC" else "-no-pie", "-nostdlib", "-e", "main",
                                                   "-o", exe, str(tmp_path / "a.c")], capture_output=True).returncode:
        pytest.skip(f"{CC} makes no 32-bit code here")
    b = Binary(exe)
    ex = sx.Executor(b)

    def ends(name):
        f = function_starting(b, next(a for a, v in b.symbols.items() if v[0] == name))
        return [p for p in ex.run(f.lo, f.lo, f.hi) if p.end == "ret"]
    assert [sx.show(p.ret) for p in ends("args")] == ["[esp0+4]-[esp0+8]"]
    assert [sx.show(p.ret) for p in ends("local")] != ["3"] and [sx.show(p.ret) for p in ends("member")] != ["0"]
    # the address of the table comes from a call that only asks for its own address
    (six,) = [p for p in ends("route") if p.ret.const == 44]
    assert "([esp0+4]-6) == 0" in [sx.show(c) for c in six.cond]


def test_a_system_call_takes_its_fourth_argument_in_r10():
    c = Asm("mov ecx, 5; mov edx, 3; mov edi, 1; syscall; ret")
    k = next(k for k, i in enumerate(c.insns) if i.mnemonic == "syscall")
    assert glosses.call_args(c, c.insns, k, argregs.at_call(c, c.insns[k])) == "{args: 1st edi = 1, 3rd edx = 3}"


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


@pytest.mark.parametrize("opt", ["-O0", "-O2"])
def test_no_path_goes_where_the_stack_protector_fails(opt, tmp_path):
    # after a store through an index the canary's slot is unknown, but no correct program changes it: paths that
    # end in __stack_chk_fail would crowd out real ones, and the branch is no condition of the program's
    if shutil.which(CC) is None:
        pytest.skip(f"{CC} not available")
    ends = []
    for flag in ("-fstack-protector-all", "-fno-stack-protector"):
        exe = str(tmp_path / flag)
        subprocess.run([CC, opt, "-w", flag, "-o", exe, os.path.join(HERE, "fixtures", "stale.c")], check=True)
        b = Binary(exe)
        paths = {}
        for addr, v in b.symbols.items():
            f = function_starting(b, addr)
            if f is not None and f.kind == "func" and not v[0].startswith("_"):
                paths[v[0]] = sx.Executor(b).run(f.lo, f.lo, f.hi)
        assert not any("stack_chk" in (c.name or "") for ps in paths.values() for p in ps for c in p.calls)
        ends.append({n: sum(p.end == "ret" for p in ps) for n, ps in paths.items()})
        assert any("stack_chk_fail" in n for n in b.plt_names().values()) == (flag == "-fstack-protector-all")
    assert ends[0] == ends[1]
