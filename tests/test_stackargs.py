"""What a 32-bit call passes (stackargs.py): the note on its line, and how many words the callee takes."""

import os
import re
import shutil
import subprocess
import sys

import iced_x86 as ix
import pytest
from asmcode import linked
from conftest import CC, HERE

from maid import glosses, interface, stackargs
from maid.binary import Binary

sys.path.insert(0, os.path.join(HERE, "..", "bench", "checks"))
import stackcheck  # noqa: E402
import viewcheck  # noqa: E402

BUILDS = [("-O0",), ("-O2",), ("-Os",), ("-O2", "-fno-pic", "-no-pie", "-fomit-frame-pointer")]
WORDS = {"five": 5, "none": 0, "wide": 3, "real": 4, "fast": 1, "takes_off": 3, "by_value": 3, "hands_on": 5}


@pytest.fixture(scope="module")
def builds(tmp_path_factory):
    if shutil.which(CC) is None:
        pytest.skip(f"{CC} not available")
    folder, out = tmp_path_factory.mktemp("stackargs"), []
    for n, flags in enumerate(BUILDS):
        exe = str(folder / f"s{n}")
        r = subprocess.run([CC, "-m32", "-g", "-w", *flags, "-o", exe, os.path.join(HERE, "fixtures", "stackargs.c")],
                           capture_output=True, text=True)
        if r.returncode:
            pytest.skip("no 32-bit C library")
        out.append(exe)
    return out


def test_a_function_takes_the_words_its_parameters_have(builds):
    for exe in builds:
        b = Binary(exe)
        at = {v[0]: a for a, v in b.symbols.items()}
        assert {n: stackargs.takes(b, at[n]).words for n in WORDS} == WORDS, exe
        assert stackargs.takes(b, at["many"]).words in (None, 1, 2)  # va_start takes the address of a parameter
        assert stackargs.takes(b, at["large_frame"]).words in (None, 2)  # esp moves by a computed amount
        assert stackargs.takes(b, at["gives"]).words == 3  # the place of the struct it returns, then two
        regs = stackargs.takes(b, at["fast"]).regs
        assert regs == {ix.Register.RCX, ix.Register.RDX}
        assert stackargs.takes(b, at["five"] + 1) == stackargs.Takes()


def test_every_note_holds_and_names_no_word_too_many(builds):
    said = 0
    for exe in builds:
        for f, rows in viewcheck.check(exe):
            notes = [r for r in rows if r[0].startswith("stack argument")]
            said += len(notes)
            assert not [r for r in notes if r[3] is not None], f.name
    assert said > 200


PLANTED = {
    "another number": (r"(= )(0x\w+|\d+)([,;}])", lambda m: m[1] + hex(int(m[2], 0) + 1) + m[3]),
    "another register": (r"(= )(e\w\w)([,;}])", lambda m: m[1] + "esp" + m[3]),
    "another place read": (r"(= value at \[e\w\w[+-])(0x\w+|\d+)(\])", lambda m: m[1] + hex(int(m[2], 0) + 4) + m[3]),
    "a word off": (r"\b1st( .*?), 2nd ", lambda m: "2nd" + m[1] + ", 1st "),
    "no word of a change since": (r"( as it was at 0x\w+)([,;}])", lambda m: m[2]),
    "computed elsewhere": (r"(computed at )(0x\w+)", lambda m: m[1] + hex(int(m[2], 16) + 0x1000)),
}


@pytest.mark.parametrize("planted", PLANTED)
def test_the_checker_finds_a_planted_mistake(builds, monkeypatch, planted):
    pattern, new = PLANTED[planted]
    real, seen = stackcheck.notes, []

    def judge(c, insns, text):
        for ln in text.splitlines():
            note = stackcheck.NOTE.match(ln)
            bad = ln if note is None else ln[:note.start(2)] + re.sub(pattern, new, ln[note.start(2):], count=1)
            if bad != ln:
                seen.append((any(why for *_, why, _ in real(c, insns, bad)), ln, bad))
        yield from ()
    monkeypatch.setattr(viewcheck.stackcheck, "notes", judge)
    for exe in builds:
        for _ in viewcheck.check(exe, dwarf=False):
            pass
    # two words may hold the same thing, and the note gives the time also of what only may have changed since
    allowed = {"a word off": len(seen) // 10, "no word of a change since": len(seen) // 2}.get(planted, 0)
    missed = [s[1:] for s in seen if not s[0]]
    assert len(seen) > 3 and len(missed) <= allowed, missed[:4]


def test_the_options_of_a_32_bit_program_are_read(builds):
    said = ["\n".join(interface.scan(Binary(exe))) for exe in builds]
    assert all("exit(3) called" in s for s in said)
    # position-independent code may keep the strings' addresses in registers across the loop
    assert 'option string "ab:"' in said[-1] and "long option --beta (takes a value; getopt returns 'b')" in said[-1]


# ------------------------------------------------------------------ hand-written code
def note(tmp_path, code: str, callee: str = "mov eax, [esp+4]; add eax, [esp+8]; ret", more: dict | None = None) -> str | None:
    """The note of the last call of `code`, a function that calls `callee`."""
    b, at = linked(str(tmp_path), {"_start": code + "; call callee; ret", "callee": callee, **(more or {})}, bits=32)
    insns = [i for i in b.decode(at["_start"], at["callee"])]
    k = max(n for n, i in enumerate(insns) if i.flow in ("call", "icall"))
    return glosses.call_args(b, insns, k)


STACK = "args by 4-byte stack word: "


def test_pushes_and_stores_are_the_words_from_the_stack_pointer_up(tmp_path):
    assert note(tmp_path, "push 7; push ebx") == "{" + STACK + "1st = ebx, 2nd = 7}"
    assert note(tmp_path, "sub esp, 8; mov dword ptr [esp+4], 7; mov [esp], ebx") == "{" + STACK + "1st = ebx, 2nd = 7}"
    assert note(tmp_path, "push 9; push 7; push ebx") == "{" + STACK + "1st = ebx, 2nd = 7}"  # it reads two
    assert note(tmp_path, "push 7; push 1; add esp, 4; push ebx") == "{" + STACK + "1st = ebx, 2nd = 7}"
    assert note(tmp_path, "push 7; sub esp, 4; mov [esp], ebx") == "{" + STACK + "1st = ebx, 2nd = 7}"


def test_a_value_that_changed_since_is_given_with_its_time(tmp_path):
    got = note(tmp_path, "push 7; push ebx; mov ebx, 3")
    assert re.fullmatch(r"\{args .*: 1st = ebx as it was at 0x\w+, 2nd = 7\}", got), got
    got = note(tmp_path, "push 7; push dword ptr [esp+8]")
    assert re.search(r"1st = value at \[esp\+8\] as it was at 0x\w+, 2nd = 7", got), got
    got = note(tmp_path, "push 7; mov eax, [ebx]; mov dword ptr [ebx], 0; push eax")
    assert re.search(r"1st = value at \[ebx\] as it was at 0x\w+", got), got


def test_nothing_is_said_past_a_place_that_is_not_followed(tmp_path):
    assert note(tmp_path, "push 7; and esp, -16; push ebx") == "{" + STACK + "1st = ebx}"
    assert note(tmp_path, "push 7; mov esp, ebp; push ebx") == "{" + STACK + "1st = ebx}"
    assert note(tmp_path, "push 7; jz 1f; push 8; 1: push ebx".replace("; 1:", "\n1:")) == "{" + STACK + "1st = ebx}"
    got = note(tmp_path, "push 7; push 8; mov byte ptr [esp], 1")
    assert re.search(r"1st in part computed at 0x\w+, 2nd = 7", got), got


@pytest.mark.parametrize("callee", [
    "lea eax, [esp+8]; push eax; call other; pop eax; ret",  # the address of a parameter goes on
    "lea eax, [esp+4]; call other; ret",  # the same in a register, read at once by what it calls
    "lea eax, [esp+4]; jmp other",
    "lea eax, [esp+4]; test ecx, ecx; jz 1f; jmp 2f\n1: add eax, 4\n2: mov eax, [eax]; ret",  # which word depends on the way
    "mov eax, ebx; test ecx, ecx; jz 1f; lea eax, [esp+4]\n1: mov eax, [eax]; ret",
    "lea eax, [esp+4]; mov eax, [ebx+eax]; ret",
    "lea eax, [esp+4]; lea eax, [ebx+eax]; mov eax, [eax]; ret",
    "mov eax, [esp+eax*4+8]; ret",
    "mov esp, eax; mov eax, [esp+4]; ret",
    "mov eax, [esp+4]; jmp eax",
    "mov eax, [esp+4]; mov [esp], eax; ret",  # it returns to its argument
    "push ebp; mov ebp, esp; test eax, eax; jz 1f; mov ebp, ebx\n1: mov eax, [ebp+8]; pop ebp; ret",
])
def test_a_callee_that_cannot_be_followed_has_no_count(tmp_path, callee):
    got = note(tmp_path, "push 9; push 7", callee, {"other": "mov eax, [eax]; ret"})
    assert "{4-byte words on the stack at the call, any stack arguments first: 1st = 7, 2nd = 9}" in got.replace("args in registers: ", ""), got


def test_registers_are_named_when_the_callee_is_seen_to_read_them(tmp_path):
    got = note(tmp_path, "mov ecx, 5; mov edx, ebx; mov eax, 1; push 3", "mov eax, ecx; imul eax, edx; add eax, [esp+4]; ret 4")
    assert got == "{args in registers: edx = ebx, ecx = 5; and by 4-byte stack word: 1st = 3}"
    # a push makes room or saves it, `sbb eax, eax` gives the carry whatever eax held
    assert note(tmp_path, "mov ecx, 5; mov eax, 1", "push ecx; sbb eax, eax; pop ecx; ret") is None


def test_a_call_that_only_finds_its_own_address_is_no_call(tmp_path):
    callee = "call 1f\n1: pop eax; mov eax, [esp+4]; ret"
    assert note(tmp_path, "push 9; push 7", callee) == "{" + STACK + "1st = 7}"


def test_functions_that_jump_to_each_other_end(tmp_path):
    got = note(tmp_path, "push 7", "jmp other", {"other": "test ebx, ebx; jz callee; mov eax, [esp+4]; ret"})
    assert "stack at the call" in got
