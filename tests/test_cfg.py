import json

from maid.binary import Binary, Insn
from maid.cfg import build, condition
from maid.db import connect
from maid.evidence import EvidenceStore
from maid.inventory import inventory
from maid.tools import Tools


def ins(text, mnemonic, flow="other", target=None):
    return Insn(0x1000, 2, text, mnemonic, flow, target)


def test_conditions_read_the_way_the_jump_goes():
    jle = ins("jle short 0x10", "jle", "cjump", 0x10)
    assert condition(ins("cmp edi, 1", "cmp"), jle) == "edi <= 1"
    assert condition(ins("test eax, eax", "test"), ins("je 0x10", "je", "cjump", 0x10)) == "eax == 0"
    assert condition(ins("test al, 4", "test"), ins("jne 0x10", "jne", "cjump", 0x10)) == "(al & 4) != 0"
    assert condition(ins("cmp qword ptr [0x3fe0], 0", "cmp"), ins("ja 0x10", "ja", "cjump", 0x10)) == \
        "[0x3fe0] >u 0"
    assert condition(None, jle) == "flags (jle) taken"


def test_cfg_view_of_main_states_both_exits(elf_pair, tmp_path):
    b = Binary(elf_pair[0])
    store = EvidenceStore(connect(str(tmp_path / "c.db")), b.sha256)
    tools = Tools(b, store)
    main = next(i for i in inventory(b) if i.name == "main")
    text = store.get(tools.call("cfg.view", {"addr": f"{main.lo:#x}"})[0])["text"]
    assert 'call puts@plt after loading "usage: sample <password>"' in text
    assert 'call puts@plt after loading "Access denied"' in text
    assert "call exit@plt (does not return)" in text
    blocks = build(b, main.lo, main.hi)
    assert blocks[0].start == main.lo and all(bl.insns for bl in blocks)
    assert {s for bl in blocks for s in bl.succs} <= {bl.start for bl in blocks}


def test_branch_claims_reach_the_report(elf_pair, tmp_path):
    from maid.cli import main as cli

    out = str(tmp_path / "o")
    assert cli(["run", elf_pair[1], "--out", out, "--quiet"]) == 0
    data = json.load(open(f"{out}/report.json"))
    claims = [c["claim"] for t in data["tasks"] for c in t["claims"]]
    assert any('which calls puts@plt after loading "usage: sample <password>"' in c for c in claims)
    assert any('"Access denied"' in c and c.startswith("In sub_") for c in claims)


import shutil
import subprocess

import pytest


@pytest.mark.parametrize("cc,flags", [
    ("gcc", ["-O2"]), ("gcc", ["-O2", "-fno-pic", "-no-pie"]), ("gcc", ["-O2", "-m32"]),
    ("gcc", ["-O2", "-m32", "-fno-pic", "-no-pie"]), ("clang", ["-O2"]), ("clang", ["-O2", "-m32"]),
])
def test_switch_tables_resolve_to_their_cases(tmp_path, cc, flags):
    import os

    if shutil.which(cc) is None:
        pytest.skip(f"{cc} not available")
    exe = str(tmp_path / "sw")
    src = os.path.join(os.path.dirname(__file__), "fixtures", "switch.c")
    if subprocess.run([cc, *flags, "-o", exe, src], capture_output=True).returncode:
        pytest.skip("cannot build this target")
    b = Binary(exe)
    f = next(a for a, (n, _) in b.symbols.items() if n == "f")
    size = b.symbols[f][1]
    tables = {a: v for a, v in b.jump_tables().items() if f <= a < f + size}
    assert len(tables) == 1
    _, targets = next(iter(tables.values()))
    assert len(targets) == 7 and all(f <= t < f + size for t in targets)
    blocks = build(b, f, f + size)
    switch = next(bl for bl in blocks if bl.insns[-1].flow == "ijump")
    assert set(switch.succs) == set(targets)  # every case block is reachable in the CFG
    from maid.inventory import inventory
    assert not any(i.kind == "func" and i.lo in targets for i in inventory(Binary(exe)))


class _Raw:
    """Enough of a Binary for cfg.setter_of: 64-bit code bytes at 0x1000."""
    bitness, reloc_ptrs = 64, {}
    machine = Binary.machine

    def __init__(self, code):
        self.code = code

    def read(self, addr, n):
        return self.code[addr - 0x1000:addr - 0x1000 + n]


def _block(*parts):
    """(binary, instructions) from (bytes, text, mnemonic, flow) tuples laid end to end."""
    code, insns, at = b"", [], 0x1000
    for raw, text, mn, flow in parts:
        insns.append(Insn(at, len(raw), text, mn, flow, 0x2000 if flow == "cjump" else None))
        code += raw
        at += len(raw)
    return _Raw(code), insns


ADD = (bytes.fromhex("4801c6"), "add rsi, rax", "add", "other")
SAR = (bytes.fromhex("48d1fe"), "sar rsi, 1", "sar", "other")
CMP = (bytes.fromhex("4839c8"), "cmp rax, rcx", "cmp", "other")
DEC = (bytes.fromhex("ffca"), "dec edx", "dec", "other")


def _jcc(opcode, name):
    return (bytes([opcode, 0]), f"{name} short 0x2000", name, "cjump")


def test_the_setter_is_the_instruction_that_last_wrote_the_flags_the_jump_reads():
    """gcc's register_tm_clones ends `add rsi, rax; sar rsi, 1; je`: the jump tests the shift's result. The
    view named the add ("result of add rsi, rax == 0"), and the rules repeated it as a fact about every ELF."""
    from maid.cfg import setter_of

    b, insns = _block(ADD, SAR, _jcc(0x74, "je"))
    s = setter_of(b, insns, 2)
    assert s is insns[1] and condition(s, insns[2]) == "result of sar rsi, 1 == 0"
    # a floating-point compare after an integer instruction: the compare decides, and reads as one
    b, insns = _block((bytes.fromhex("31c0"), "xor eax, eax", "xor", "other"),
                      (bytes.fromhex("660f2fc8"), "comisd xmm1, xmm0", "comisd", "other"), _jcc(0x73, "jae"))
    s = setter_of(b, insns, 2)
    assert s is insns[1] and condition(s, insns[2]) == "xmm1 >= xmm0 (floating-point compare)"
    b, insns = _block((bytes.fromhex("660f2ec8"), "ucomisd xmm1, xmm0", "ucomisd", "other"), _jcc(0x7a, "jp"))
    assert condition(setter_of(b, insns, 1), insns[1]) == "xmm1 or xmm0 is NaN (floating-point compare)"
    # dec leaves the carry flag alone: jb still reads the compare, jbe reads both and gets no relation
    b, insns = _block(CMP, DEC, _jcc(0x72, "jb"))
    assert setter_of(b, insns, 2) is insns[0]
    b, insns = _block(CMP, DEC, _jcc(0x76, "jbe"))
    assert setter_of(b, insns, 2) is None and condition(None, insns[2]) == "flags (jbe) taken"
    # a call between the compare and the jump: the flags are the callee's
    b, insns = _block(CMP, (bytes.fromhex("e800000000"), "call 0x3000", "call", "call"), _jcc(0x74, "je"))
    assert setter_of(b, insns, 2) is None
    # != is true of a NaN, and the jump is not taken then
    b, insns = _block((bytes.fromhex("660f2ec8"), "ucomisd xmm1, xmm0", "ucomisd", "other"), _jcc(0x75, "jne"))
    assert condition(setter_of(b, insns, 1), insns[1]) == "xmm1 != xmm0 and neither is NaN (floating-point compare)"
    # a shift by cl leaves the flags alone when cl is 0: nothing is said of its result
    b, insns = _block((bytes.fromhex("d3e0"), "shl eax, cl", "shl", "other"), _jcc(0x74, "je"))
    assert condition(setter_of(b, insns, 1), insns[1]) == "je after shl eax, cl"
    # imul leaves the zero flag undefined: the jump is named after it, with no claim about its result
    b, insns = _block((bytes.fromhex("0fafc2"), "imul eax, edx", "imul", "other"), _jcc(0x74, "je"))
    assert condition(setter_of(b, insns, 1), insns[1]) == "je after imul eax, edx"


def test_what_a_compare_named_and_the_jump_finds_changed_is_said_so():
    from asmcode import Asm
    from maid.cfg import changed_since

    def between(cmp, *then):
        c = Asm("; ".join([cmp, *then, "jg .+2"]))
        return changed_since(c, c.insns, 0, len(then) + 1)
    assert between("cmp eax, 1", "mov eax, ecx") == ["eax"]
    assert between("cmp eax, 1", "mov edx, ecx") == []
    assert between("cmp byte ptr [r12+1], 0x20", "lea r12, [r12+1]") == ["r12"]
    # what is written is the decoder's word: cdq writes edx without naming it, lea reads its operand
    assert between("cmp edx, 5", "cdq") == ["edx"]
    assert between("cmp esi, 5", "lea eax, [rdi+1]") == []
    # every one of them, not only the first
    assert between("cmp eax, ebx", "mov ebx, 1", "mov eax, 2") == ["eax", "ebx"]
    # a store over what was compared: `if (flag == 5) { flag = 1; ...` compiled to cmp, mov, jne
    assert between("cmp dword ptr [rdi+4], 5", "mov dword ptr [rdi+4], 0") == ["[rdi+4]"]
    assert between("cmp dword ptr [rdi+4], 5", "mov dword ptr [rdi+8], 0") == []
    assert between("cmp dword ptr [rdi+4], 5", "mov dword ptr [rsi+8], 0") == ["[rdi+4]"]  # it may be the same place
    # floating point: a vector register, and the x87 stack, which fcomip itself moves
    assert between("comisd xmm1, xmm0", "movapd xmm1, xmm2") == ["xmm1"]
    assert between("fcomip st, st(1)") == ["st", "st(1)"]
    assert between("fcomi st, st(1)", "fstp st(0)") == ["st", "st(1)"]


def test_a_signed_compare_shows_a_negative_number():
    from asmcode import Asm

    def shown(cmp, jump):
        c = Asm(f"{cmp}; {jump} .+2")
        return condition(c.insns[0], c.insns[1])
    assert shown("cmp edi, -4", "jge") == "edi >= -0x4"
    assert shown("cmp qword ptr [rdi+8], -1", "jl") == "[rdi+8] < -0x1"
    assert shown("cmp al, 0x80", "jg") == "al > -0x80" and shown("cmp r9w, -2", "jle") == "r9w <= -0x2"
    assert shown("cmp edi, -4", "jae") == "edi >=u 0xfffffffc" and shown("cmp edi, 4", "jge") == "edi >= 4"


def test_a_jump_that_goes_by_rcx_is_not_given_a_compare():
    from asmcode import Asm

    c = Asm("cmp eax, 1; 1: loop 1b; jrcxz 1b")
    assert condition(None, c.insns[1]) == "rcx != 0 once this instruction has taken 1 from it"
    assert condition(None, c.insns[2]) == "rcx == 0"


def test_no_view_of_the_sample_names_a_stale_setter(elf_pair, tmp_path):
    """Every "result of X" in the sample's control-flow views names the instruction just before the jump or
    one followed only by instructions that leave the flags alone: checked against the decoder's flag data."""
    import iced_x86 as ix

    from maid.cfg import _STATUS

    b = Binary(elf_pair[1])
    store = EvidenceStore(connect(str(tmp_path / "s.db")), b.sha256)
    tools = Tools(b, store)
    seen = 0
    for f in inventory(b):
        if f.kind != "func":
            continue
        for bl in build(b, f.lo, f.hi):
            for k, i in enumerate(bl.insns):
                if i.flow != "cjump":
                    continue
                from maid.cfg import setter_of
                s = setter_of(b, bl.insns, k)
                if s is None:
                    continue
                seen += 1
                after = bl.insns[bl.insns.index(s) + 1:k]
                read = ix.Decoder(64, b.read(i.addr, i.length), ip=i.addr).decode().rflags_read & _STATUS
                assert not any(ix.Decoder(64, b.read(x.addr, x.length), ip=x.addr).decode().rflags_modified & read
                               for x in after), (hex(i.addr), s.text)
        if any(i.flow == "cjump" for i in b.decode(f.lo, f.hi)):
            text = store.get(tools.call("cfg.view", {"addr": f"{f.lo:#x}"})[0])["text"]
            assert "result of add rsi, rax == 0" not in text or "sar rsi" not in "\n".join(
                x.text for x in b.decode(f.lo, f.hi))
    assert seen
