#!/usr/bin/env python3
"""Are the facts maid computes true? Reads the evidence text a writer is shown and judges it by the decoder.

maid tells its models what code can compute: under which condition a branch is taken and where it goes (cfg.view),
what each argument register holds at a call (the {args: ...} notes of disasm.range, the call lines of values.view),
what a function returns (values.view). A small model repeats such a line, and the gate lets it pass, because the
line is evidence. So a wrong line is worse than no line. This script takes the text apart and checks each statement
against iced-x86's operand, flag and register data, sharing no code with what wrote it:

- a branch condition is evaluated on pairs of numbers beside the flags the compare would set and what the jump does
  with them, so a swapped operand, a wrong direction or a constant off by one is found; what it names must still
  hold at the jump, or the line must say as of when it does; the jump must go where the line says;
- an argument note must say what the last instruction to write that register put there, and the same about when; it
  must have every register set just above the call that the function called reads before writing it;
- the note of a 32-bit call must say what each word on the stack and each register it names holds (stackcheck.py);
- a return line must name every way out of the function through a jump to another one, call `ret@` only what is a
  call or such a jump, and list the constant that a return is seen to load. Whether a value computed in more steps
  is right is not checked here but by tests/test_symex_diff.py, which runs the code on another emulator;
- a call line's constant must be the one the code before the call loads;
- with --more, a function said never to return must have no way through it that does, and one that "reads only"
  some registers must not be seen to read another.

A path that the code itself rules out (`test eax, eax` and then `jb`) counts as a way out here, so a true line can
be called wrong; no compiler's output did that in the runs so far.
What it does not see: a store through one register over what was read through another, an indirect jump into the
middle of a window whose targets were not found.

    python bench/checks/viewcheck.py BINARY [BINARY ...]          # counts, one line per kind of statement
    python bench/checks/viewcheck.py --list BINARY                # and every wrong statement
    python bench/checks/viewcheck.py --jsonl out.jsonl BINARY     # the same, one JSON object a line

With pyelftools and a build that has debug information (-g) it also counts the registers named at calls to
functions that have no such parameter, and with --more those a "reads only" note names. No program is run and no
model is called.
"""

from __future__ import annotations

import argparse
import collections
import itertools
import json
import os
import re
import sys

import iced_x86 as ix

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import stackcheck  # noqa: E402 - beside this file

from maid.binary import open_binary  # noqa: E402
from maid.db import connect
from maid.evidence import EvidenceStore
from maid.inventory import inventory
from maid.tools import Tools

BIT = ix.RflagsBits
STATUS = BIT.ZF | BIT.SF | BIT.CF | BIT.OF | BIT.PF
ACC = ix.OpAccess
MAYBE = {ACC.COND_WRITE, ACC.READ_COND_WRITE}
WRITE = {ACC.WRITE, ACC.READ_WRITE} | MAYBE
INFO = ix.InstructionInfoFactory()
KIND = ix.OpKind
CC = ix.ConditionCode
MN = ix.Mnemonic
ENDS = ("call", "icall", "jump", "ijump", "cjump", "ret", "invalid")
ORD = ("1st", "2nd", "3rd", "4th", "5th", "6th")
SYSV = ("RDI", "RSI", "RDX", "RCX", "R8", "R9")
WIN = ("RCX", "RDX", "R8", "R9")
COPY = {MN.MOV, MN.MOVZX, MN.MOVSX, MN.MOVSXD, MN.LEA}
FLOAT = re.compile(r"^v?u?comis[sd]$|^fu?comip?$")
NEVER = {"exit", "_exit", "abort", "__stack_chk_fail", "__assert_fail", "err", "errx", "longjmp", "__longjmp_chk",
         "_Exit", "quick_exit", "__fortify_fail", "__cxa_throw", "pthread_exit", "ExitProcess", "ExitThread"}
LONG = 0x8000  # bytes of a function: longer ones are left out, for time

REGS = {}
for _n in dir(ix.Register):
    if re.fullmatch(r"[A-Z][A-Z0-9]*", _n) and _n != "NONE":
        REGS[_n.lower()] = getattr(ix.Register, _n)
REGS |= {f"r{k}b": REGS[f"r{k}l"] for k in range(8, 16)}  # iced calls it r8l
REGS |= {"st": ix.Register.ST0, **{f"st({k})": REGS[f"st{k}"] for k in range(8)}}
X87 = {REGS[f"st{k}"] for k in range(8)}
PC = (ix.Register.NONE, ix.Register.RIP, ix.Register.EIP)


def full(reg: int) -> int:
    return ix.RegisterExt.full_register(reg)


def signed(v: int, bits: int = 64) -> int:
    v &= (1 << bits) - 1
    return v - (1 << bits) if v >> bits - 1 else v


class Code:
    """One binary, with each instruction's flags, registers and memory use as the decoder gives them."""

    def __init__(self, b):
        self.b = b
        self.seen: dict[int, tuple] = {}
        self.back: dict[int, bool] = {}  # function -> whether it may return
        self.reads: dict[int, set[int]] = {}  # function -> the argument registers it is seen to read (_reads)
        jumps = {i.target for part in b.sweep().values() for i in part if i.flow in ("jump", "cjump")}
        self.lands = jumps | {t for d in b.jump_table_details().values() for t in d.targets}

    def of(self, ins) -> tuple:
        """(decoded instruction, {full register: access} it writes, the memory it stores to)."""
        if ins.addr not in self.seen:
            d = self.b.machine(ins.addr)
            info = INFO.info(d)
            regs = {full(u.register): u.access for u in info.used_registers() if u.access in WRITE}
            if d.fpu_stack_increment_info().writes_top:
                regs |= dict.fromkeys(X87, ACC.WRITE)
            self.seen[ins.addr] = d, regs, [m for m in info.used_memory() if m.access in WRITE]
        return self.seen[ins.addr]

    def sources(self, d, first: int = 0) -> tuple[set, list]:
        """The registers and the memory that the operands from number `first` on are made of."""
        regs, mem = set(), []
        for k in range(first, d.op_count):
            if d.op_kind(k) == KIND.REGISTER:
                regs.add(full(d.op_register(k)))
            elif d.op_kind(k) == KIND.MEMORY:
                regs |= {full(r) for r in (d.memory_base, d.memory_index) if r not in PC}
                if d.mnemonic != MN.LEA:
                    mem = [m for m in INFO.info(d).used_memory() if m.access != ACC.WRITE]
        return regs, mem

    def stale(self, insns: list, j: int, k: int, first: int = 0) -> tuple[set, bool, str]:
        """What the operands of insns[j] are made of that something before insns[k] changes: (registers,
        whether the memory is stored to, the instruction that does it)."""
        regs, mem = self.sources(self.of(insns[j])[0], first)
        gone, over, by = set(), False, ""
        for x in insns[j + 1:k]:
            _, wrote, stores = self.of(x)
            hit = regs & set(wrote)
            here = any(same_place(m, s) for m in mem for s in stores)
            if hit - gone or here and not over:
                by = by or x.text
            gone |= hit
            over |= here
        return gone, over, by


def same_place(m, n) -> bool:
    """Whether two uses of memory share a byte, as far as one can tell: made from the same registers."""
    def key(u):
        return [0 if r in PC else full(r) for r in (u.base, u.index)], u.scale if u.index else 1, \
            u.segment if u.segment in (ix.Register.FS, ix.Register.GS) else 0
    if key(m) != key(n):
        return False
    a, c = signed(m.displacement), signed(n.displacement)
    size = [ix.MemorySizeInfo(u.memory_size).size or 1 for u in (m, n)]
    return a < c + size[1] and c < a + size[0]


STAMP = re.compile(r" \(([^()]*(?:\(\d\))?[^()]*(?:\(\d\))?) as (?:it was|they were) at (0x[0-9a-f]+)\)$")


def unsaid(c: Code, insns: list, j: int, k: int, names: list[str] | None, first: int = 0) -> str | None:
    """Why a statement made from insns[j] does not hold at insns[k], when it does not say so. names: what the
    statement says is as of then; None when it says so of all of it."""
    gone, over, by = c.stale(insns, j, k, first)
    d = c.of(insns[j])[0]
    if d.fpu_stack_increment_info().increment:
        gone, by = c.sources(d)[0], insns[j].text
    if names is not None:
        gone -= {full(REGS[n]) for n in names if n in REGS}
        over = over and not any("[" in n for n in names)
    return f"`{by}` changes what it is about before it is used, and the line does not say so" if gone or over else None


# ------------------------------------------------------------------ branch conditions
IF = re.compile(r"^(0x[0-9a-f]+): if \((.*)\) goto (.*?)(0x[0-9a-f]+)?(?: \(outside the function\))? else (?:B\d+ at (0x[0-9a-f]+)|fall through)$")
AFTER = re.compile(r"^(?:result of (.+) (==|!=|<|>=) 0|(j\w+) after (.+))$")
RELATION = {"==": lambda a, b, w: a == b, "!=": lambda a, b, w: a != b,
            "<": lambda a, b, w: signed(a, w) < signed(b, w), "<=": lambda a, b, w: signed(a, w) <= signed(b, w),
            ">": lambda a, b, w: signed(a, w) > signed(b, w), ">=": lambda a, b, w: signed(a, w) >= signed(b, w),
            "<u": lambda a, b, w: a < b, "<=u": lambda a, b, w: a <= b, ">u": lambda a, b, w: a > b, ">=u": lambda a, b, w: a >= b}
SAID = re.compile(r"^(?:\((?P<l>.+?) (?P<by>[-&]) (?P<r>.+)\)|(?P<x>.+?)) (?P<op>==|!=|<=u|<u|>=u|>u|<=|<|>=|>) (?P<y>\S+)$")
NAN = float("nan")


def taken(cc: int, flags: dict) -> bool:
    """What the processor does with a condition code: Intel's table."""
    z, s, c, o, p = (flags[f] for f in "zscop")
    return {CC.E: z, CC.NE: not z, CC.B: c, CC.AE: not c, CC.BE: c or z, CC.A: not (c or z), CC.S: s, CC.NS: not s,
            CC.L: s != o, CC.GE: s == o, CC.LE: z or s != o, CC.G: not z and s == o, CC.O: o, CC.NO: not o,
            CC.P: p, CC.NP: not p}[cc]


def after(mn: int, a: int, b: int, w: int) -> dict:
    """The flags after `cmp a, b` or `test a, b` of w bits."""
    r = (a - b if mn == MN.CMP else a & b) & ((1 << w) - 1)
    top = w - 1
    return {"z": r == 0, "s": bool(r >> top), "c": mn == MN.CMP and a < b,
            "o": mn == MN.CMP and bool(((a ^ b) & (a ^ r)) >> top), "p": bin(r & 0xff).count("1") % 2 == 0}


def _pair(d) -> tuple[int, int | None]:
    """(bits, the immediate) of a compare."""
    w = 8 * (ix.RegisterExt.size(d.op0_register) if d.op0_kind == KIND.REGISTER else ix.MemorySizeInfo(d.memory_size).size)
    imm = None if d.op1_kind in (KIND.REGISTER, KIND.MEMORY) else d.immediate(1) & ((1 << w) - 1)
    return w, imm


def bare(text: str) -> list[str]:
    """The operands of an instruction's text without their sizes."""
    ops, depth = [""], 0
    for ch in text.split(" ", 1)[1] if " " in text else "":
        depth += (ch == "[") - (ch == "]")
        if ch == "," and not depth:
            ops.append("")
        else:
            ops[-1] += ch
    return [re.sub(r"^(?:\w+ ptr )", "", o.strip()) for o in ops]


def relation(said: str, setter, d, jump) -> str | None:
    """Why the stated relation is not what makes `jump` go after the compare `setter` (d, decoded)."""
    ops = bare(setter.text)
    if FLOAT.match(setter.mnemonic):
        return _float(said, ops, jump)
    m = SAID.match(said)
    if not m:
        return "not a form this check reads"
    w, imm = _pair(d)
    edge = [0, 1, 2, 5, (1 << w - 1) - 1, 1 << w - 1, (1 << w - 1) + 1, (1 << w) - 2, (1 << w) - 1]
    if imm is not None:
        edge += [imm + k & (1 << w) - 1 for k in (-1, 0, 1)] + [-imm & (1 << w) - 1]
    for a, b in itertools.product(edge, edge if imm is None else [imm]):
        if ops[0] == ops[1] and a != b:
            continue
        def value(token: str) -> int | None:
            if re.fullmatch(r"-?(?:0x[0-9a-f]+|\d+)", token):
                return int(token, 0) & (1 << w) - 1
            return a if token == ops[0] else b if token == ops[1] else None  # noqa: B023
        if m["by"]:
            x, y = value(m["l"]), value(m["r"])
            x = None if x is None or y is None else (x - y if m["by"] == "-" else x & y) & (1 << w) - 1
        else:
            x = value(m["x"])
        y = value(m["y"])
        if x is None or y is None:
            return f"it names something that `{setter.text}` does not"
        if RELATION[m["op"]](x, y, w) != taken(jump.condition_code, after(d.mnemonic, a, b, w)):
            return f"`{setter.text}` with {a:#x} and {b:#x} makes the jump go the other way"
    return None


def _float(said: str, ops: list[str], jump) -> str | None:
    said = said.removesuffix(" (floating-point compare)")
    x, y = map(re.escape, ops)
    for a, b in ((1.0, 2.0), (2.0, 1.0), (1.0, 1.0), (NAN, 1.0), (1.0, NAN)):
        nan = a != a or b != b
        flags = {"z": nan or a == b, "c": nan or a < b, "p": nan, "s": False, "o": False}
        if re.fullmatch(rf"{x} or {y} is NaN", said):
            says = nan
        elif re.fullmatch(rf"neither {x} nor {y} is NaN", said):
            says = not nan
        else:
            m = re.fullmatch(rf"{x} (==|!=|<=|>=|<|>) {y}( or either is NaN| and neither is NaN)?", said)
            if not m:
                return "not a form this check reads"
            says = {"==": a == b, "!=": a != b, "<": a < b, "<=": a <= b, ">": a > b, ">=": a >= b}[m[1]]
            says = says or nan if (m[2] or "").startswith(" or") else says and not nan if m[2] else says
        if says != taken(jump.condition_code, flags):
            return f"with {a} and {b} the jump goes the other way"
    return None


def conditions(c: Code, insns: list, text: str):
    """(address, statement, None when it holds or why not, "stated" or "silent") for each `if (...)` line."""
    at = {i.addr: k for k, i in enumerate(insns)}
    for ln in text.splitlines():
        if ": if (" not in ln:
            continue
        m = IF.match(ln)
        if not m:
            yield int(ln.split(":")[0], 16), ln, "not a form this check reads", "stated"
            continue
        k, said = at[int(m[1], 16)], m[2]
        jump = c.of(insns[k])[0]
        if c.b.reloc_in(insns[k]) is None and (m[4] is None or int(m[4], 16) != jump.near_branch_target):
            yield insns[k].addr, ln, f"the jump goes to {jump.near_branch_target:#x}", "stated"
            continue
        on = next((i for i in insns[k + 1:] if not i.pad), None)
        if m[5] and (on is None or not insns[k].end <= int(m[5], 16) <= on.addr):
            yield insns[k].addr, ln, "what is said to come next does not", "stated"
            continue
        if said.startswith("stack canary "):
            yield insns[k].addr, said, _canary(c, insns, k, said), "stated"
            continue
        by_count = _count(said, insns[k])
        if by_count is not None:
            yield insns[k].addr, said, by_count or None, "stated"
            continue
        need = jump.rflags_read & STATUS
        j, why = None, "nothing before it in the block sets them"
        for n in range(k - 1, -1, -1):
            if insns[n + 1].addr in c.lands:
                why = "another path joins between the two"
                break
            if insns[n].flow in ENDS:
                why = "a call or a jump lies between"
                break
            got = c.of(insns[n])[0].rflags_modified & need
            if got:
                j, why = (n, None) if got == need else (None, "two instructions each set part of them")
                break
        if re.fullmatch(r"flags \(j\w+\) taken|(?:j|loop)\w+ taken", said):
            yield insns[k].addr, said, None, "silent"
            continue
        if j is None:
            yield insns[k].addr, said, f"a condition is stated, but {why}", "stated"
            continue
        yield insns[k].addr, said, _condition(c, insns, j, k, said, jump), "stated"


def _condition(c: Code, insns: list, j: int, k: int, said: str, jump) -> str | None:
    setter = insns[j]
    d = c.of(setter)[0]
    said = re.sub(r" <[^<>]*@reloc>$", "", said)
    m = STAMP.search(said)
    names = re.split(r", | and ", m[1]) if m else []
    if m:
        said = said[:m.start()]
        if int(m[2], 16) != setter.addr:
            return f"the compare is at {setter.addr:#x}"
    am = AFTER.match(said)
    if am:
        if (am[1] or am[4]) != setter.text:
            return f"the flags come from `{setter.text}`"
        if am[3]:
            return None if am[3] == insns[k].mnemonic else "another jump is named"
        if d.mnemonic in (MN.SHL, MN.SHR, MN.SAR, MN.SAL) and d.op1_kind == KIND.REGISTER:
            return "a shift by cl leaves the flags alone when cl is 0"
        if d.rflags_undefined & jump.rflags_read:
            return "the instruction leaves that flag undefined"
        right = {CC.E: "==", CC.NE: "!=", CC.S: "<", CC.NS: ">="}.get(jump.condition_code)
        return None if am[2] == right else "the jump does not go by that"
    if not (setter.mnemonic in ("cmp", "test") or FLOAT.match(setter.mnemonic)):
        return f"a relation is stated, but the flags come from `{setter.text}`"
    return relation(said, setter, d, jump) or unsaid(c, insns, j, k, names)


def _count(said: str, ins) -> str | None:
    """For a jump that goes by rcx: "" when that is what the line says, else why not. None for another jump."""
    if not re.match(r"loop|j[re]?cxz", ins.mnemonic):
        return None
    want = {"jrcxz": r"rcx == 0", "jecxz": r"ecx == 0", "loop": r"[er]cx != 0 once this instruction has taken 1 from it"}
    return "" if said == f"{ins.mnemonic} taken" or re.fullmatch(want.get(ins.mnemonic, "$^"), said) else "it goes by rcx"


def _canary(c: Code, insns: list, k: int, said: str) -> str | None:
    """A line that says "stack canary": one way on must do nothing but call __stack_chk_fail, or the compare must
    be with the canary itself, and the line must have the two ways the right way round."""
    def fails(a: int) -> bool:
        for i in c.b.decode(a, a + 64):
            if i.flow in ("call", "icall"):
                return "stack_chk_fail" in ((c.b.name_of(i.target) if i.target is not None else i.text) or
                                            c.b.reloc_in(i) or "") or "stack_chk_fail" in _slot(c, i)
            if i.flow != "other":
                return False
        return False
    goes, falls = fails(insns[k].target), fails(insns[k].end)
    if goes or falls:
        return None if ("unchanged" in said) == (falls and not goes) else "the two ways are the wrong way round"
    return None if any(re.search(r"fs:\[0x28\]|gs:\[0x14\]", i.text) for i in insns[max(0, k - 4):k]) else \
        "no way on calls __stack_chk_fail"


def _slot(c: Code, ins) -> str:
    return next((n for r in ins.refs if (n := c.b.name_of(r))), "")


# ------------------------------------------------------------------ argument notes on call lines
CALL = re.compile(r"^(0x[0-9a-f]+): .*\{args: (.*)\}")
NEAR = 12  # a note looks this many instructions back
ARG = re.compile(r"^(1st|2nd|3rd|4th|5th|6th) (\w+) (?:computed at (0x[0-9a-f]+)|= (.*?)(?: as it was at (0x[0-9a-f]+))?)$")


def arguments(c: Code, insns: list, text: str):
    at = {i.addr: k for k, i in enumerate(insns)}
    order = [getattr(ix.Register, r) for r in (WIN if c.b.format in ("PE32+", "COFF") else SYSV)]
    for m in filter(None, map(CALL.match, text.splitlines())):
        k = at[int(m[1], 16)]
        for part in m[2].split(", "):
            yield insns[k].addr, part, _argument(c, insns, k, part, order), "stated"


def writer(c: Code, insns: list, k: int, reg: int) -> tuple[int | None, str]:
    """The last instruction before insns[k] that writes reg, in the stretch that only leads there; or why none."""
    for j in range(k - 1, -1, -1):
        if insns[j + 1].addr in c.lands:
            return None, "a jump lands between where the register is set and the call"
        if insns[j].flow in ENDS:
            return None, "the register is not set between the last jump or call and this one"
        if reg in c.of(insns[j])[1]:
            return j, ""
    return None, "nothing sets the register"


def _argument(c: Code, insns: list, k: int, part: str, order: list) -> str | None:
    m = ARG.match(part)
    if not m:
        return "not a form this check reads"
    n = ORD.index(m[1])
    if n >= len(order) or full(REGS.get(m[2], 0)) != order[n]:
        return f"{m[2]} is not the {m[1]} argument's register"
    j, why = writer(c, insns, k, order[n])
    if j is None:
        return why
    by = insns[j]
    stamp = m[3] or m[5]
    if stamp and int(stamp, 16) != by.addr:
        return f"the last to write it is `{by.text}` at {by.addr:#x}"
    if m[3]:
        return None
    d, wrote, _ = c.of(by)
    if wrote[order[n]] in MAYBE:
        return f"`{by.text}` may leave the register as it was"
    if d.op_count < 1 or d.op0_kind != KIND.REGISTER or d.op0_register != REGS[m[2]]:
        return f"`{by.text}` does not write {m[2]}"
    same = d.op_count == 2 and d.op1_kind == KIND.REGISTER and d.op1_register == d.op0_register
    if d.mnemonic in (MN.XOR, MN.SUB) and same:
        return None if m[4] == "0" else "the register is set to 0"
    if d.mnemonic not in COPY:
        return f"`{by.text}` does not copy its operand, it computes from it"
    if c.b.reloc_in(by):
        return "the linker fills in what it is"
    wrong = _source(m[4], d)
    if wrong:
        return f"`{by.text}`: {wrong}"
    if order[n] in c.sources(d, 1)[0] and not m[5]:
        return f"`{by.text}` changes what it reads"
    return unsaid(c, insns, j, k, None if m[5] else [], 1) if not m[5] else None


def _address(text: str) -> tuple[dict, int] | None:
    """({register: factor}, displacement) of an address such as rbx+rax*4-0x10."""
    out, disp = collections.Counter(), 0
    for sign, term in re.findall(r"([+-]?)([^+-]+)", text):
        m = re.fullmatch(r"([a-z]\w*)(?:\*(\d))?", term)
        if m and m[1] in REGS and sign != "-":
            out[REGS[m[1]]] += int(m[2] or 1)
        elif re.fullmatch(r"0x[0-9a-f]+|\d+", term):
            disp += int(term, 0) * (-1 if sign == "-" else 1)
        else:
            return None
    return dict(out), disp


def _source(said: str, d) -> str | None:
    """Why `said` is not what the copy or lea d puts into its register."""
    m = re.fullmatch(r"value at (?:(fs|gs):)?\[(.+)\]", said)
    if m or d.mnemonic == MN.LEA:
        if d.op1_kind != KIND.MEMORY or bool(m) == (d.mnemonic == MN.LEA):
            return "it is an address, not what lies there, or the other way round"
        seg = {ix.Register.FS: "fs", ix.Register.GS: "gs"}.get(d.memory_segment)
        if m and m[1] != seg:
            return "another segment"
        got = _address(m[2] if m else re.sub(r"^address (?:of stack )?", "", said))
        want = collections.Counter()
        disp = d.ip_rel_memory_address if d.is_ip_rel_memory_operand else d.memory_displacement
        for r, f in ((d.memory_base, 1), (d.memory_index, d.memory_index_scale)):
            if r not in PC:
                want[r] += f
        if got is None or got[0] != dict(want) or (got[1] - disp) % (1 << 64):
            return "another address"
        if not m and ("stack" in said) != (d.memory_base in (REGS["rsp"], REGS["rbp"], REGS["esp"], REGS["ebp"])):
            return "said of the stack, or not, wrongly"
        return None
    if d.op1_kind == KIND.REGISTER:
        return None if REGS.get(said.removeprefix("address of stack ")) == d.op1_register else "another register"
    if d.op1_kind == KIND.MEMORY:
        return "it is loaded from memory"
    if not re.fullmatch(r"-?(?:0x[0-9a-f]+|\d+)", said):
        return "it is a number"
    w = 8 * ix.RegisterExt.size(d.op0_register)
    return None if (int(said, 0) - d.immediate(1)) % (1 << w) == 0 else "another number"


# ------------------------------------------------------------------ what a function returns, what a call receives
def _takes_return(c: Code, t: int) -> bool:
    """The code at t starts by overwriting or dropping its own return address."""
    first = next(iter(c.b.decode(t, t + 15)), None)
    return first is not None and re.match(r"mov (?:qword ptr )?\[rsp\], |pop |add rsp, |lea rsp, ", first.text) is not None


class Ways:
    """Where a function's paths lead, wherever its code lies: the jumps to another function (out) or to nobody
    knows where (open), the returns (rets), and what runs right before each instruction (before)."""

    def __init__(self, c: Code, lo: int, hi: int, starts: set[int]):
        self.lo, self.out, self.open, self.rets = lo, set(), set(), set()
        self.before = collections.defaultdict(set)
        seen, work = set(), [lo]
        while work and len(seen) < 20000:
            a = work.pop()
            if a in seen:
                continue
            seen.add(a)
            ins = next(iter(c.b.decode(a, a + 15)), None)
            if ins is None or ins.flow == "invalid":
                continue
            t = ins.target if c.b.reloc_in(ins) is None else None
            on = [ins.end]
            if ins.flow == "ret":
                self.rets.add(a)
                on = []
            elif ins.flow == "jump" and (t is None or t in starts and not lo <= t < hi):
                on = []
                if self._back(c, ins, t, starts):
                    self.out.add(a)
            elif ins.flow == "jump":
                on = [t]
            elif ins.flow == "cjump":
                on += [] if t is None else [t]
            elif ins.flow == "ijump":
                table = c.b.jump_tables().get(a)
                on = table[1] if table else []
                # the compiler's own (de)register_tm_clones compares an address with itself, so never gets to its jump
                if not table and not any("_ITM_" in _slot(c, i) for i in c.b.decode(a - 12, a)):
                    self.open.add(a)
            elif ins.flow == "call" and t is not None and _takes_return(c, t):
                self.open.add(a)  # a retpoline: it goes on to where a register says
                on = []
            elif ins.flow in ("call", "icall") and (ins.end == hi or ins.end in starts or not self._back(c, ins, t, starts)):
                on = []
            for x in on:
                self.before[x].add(a)
                work.append(x)

    @staticmethod
    def _back(c: Code, ins, t: int | None, starts: set[int]) -> bool:
        """Whether what is called or jumped to may come back: a function here that no path returns from does not."""
        name = (c.b.plt_names().get(t) if t is not None else _slot(c, ins)) or ""
        if t is None or name:
            return name.split("@")[0] not in NEVER
        if t not in c.back:
            c.back[t] = True  # while it is being looked at, and for one that calls itself
            if t in starts:
                hi = min((x for x in starts if x > t), default=t + LONG)
                w = Ways(c, t, hi, starts)
                c.back[t] = bool(w.out or w.open or w.rets)
        return c.back[t]

    def numbers(self, c: Code, at: int, reg: int) -> tuple[set[int], bool]:
        """The numbers that instructions leading to `at` put into reg last, and whether they all put one."""
        got, every, seen, work = set(), at != self.lo, set(), list(self.before[at])
        while work:
            a = work.pop()
            if a in seen:
                continue
            seen.add(a)
            ins = next(iter(c.b.decode(a, a + 15)))
            if ins.flow in ("call", "icall"):
                every = False
            elif reg in c.of(ins)[1]:
                v = _number(c, ins)
                every = every and v is not None
                got |= set() if v is None else {v}
            else:
                every = every and a != self.lo
                work += self.before[a]
        return got, every


def returns(c: Code, f, text: str, starts: set[int]):
    line = next((ln for ln in text.splitlines() if ln.startswith("; eax when it returns")), None)
    if line is None:
        return
    ways = Ways(c, f.lo, f.hi, starts)
    why = None
    named = {int(a, 16) for a in re.findall(r"ret@(0x[0-9a-f]+)", line)}
    missing = sorted((ways.out | ways.open) - named)
    if missing:
        why = "other paths end in a jump to another function and return what it returns: " + \
            ", ".join(f"{a:#x}" for a in missing[:4])
    for a in named - ways.out - ways.open:
        ins = next(iter(c.b.decode(a, a + 15)), None)
        if ins is None or ins.flow not in ("call", "icall"):
            why = why or f"{a:#x} is not a call, nor a jump to another function"
    said = {int(s, 0) & 0xffffffff for s in line.split(": ", 1)[1].split(" | ") if NUMBER.fullmatch(s)}
    could, every = set(), True
    for a in sorted(ways.rets):
        v = _loaded(c, a, REGS["rax"])
        if v is not None and v & 0xffffffff not in said:
            why = why or f"the return at {a:#x} comes right after eax = {v:#x}"
        got, all_of = ways.numbers(c, a, REGS["rax"])
        could |= {v & 0xffffffff for v in got}
        every = every and all_of
    if every and said - could:
        why = why or f"no path returns {min(said - could):#x}"
    if every and ways.rets and not ways.out | ways.open and " when it returns: untouched" in line:
        why = why or "it is set on every path"
    yield f.lo, line, why, "stated"


NUMBER = re.compile(r"-?(?:0x[0-9a-f]+|\d+)")


def _number(c: Code, ins) -> int | None:
    """The number an instruction puts into its register, whatever ran before it."""
    d = c.of(ins)[0]
    if d.op_count != 2 or d.op0_kind != KIND.REGISTER or ix.RegisterExt.size(d.op0_register) < 4 or c.b.reloc_in(ins):
        return None
    if d.mnemonic in (MN.XOR, MN.SUB) and d.op1_kind == KIND.REGISTER and d.op1_register == d.op0_register:
        return 0
    if d.mnemonic == MN.MOV and d.op1_kind not in (KIND.REGISTER, KIND.MEMORY):
        return d.immediate(1) & (1 << 8 * ix.RegisterExt.size(d.op0_register)) - 1
    if d.mnemonic == MN.OR and d.op1_kind not in (KIND.REGISTER, KIND.MEMORY) and signed(d.immediate(1)) == -1:
        return (1 << 8 * ix.RegisterExt.size(d.op0_register)) - 1
    return d.ip_rel_memory_address if d.mnemonic == MN.LEA and d.is_ip_rel_memory_operand else None


def _loaded(c: Code, at: int, reg: int) -> int | None:
    """The number put into reg shortly before the instruction at `at`, when only that leads there."""
    s = next((s for s in c.b.code_sections if s.contains(at)), None)
    insns = [i for i in c.b.sweep().get(s.name, ()) if at - 64 <= i.addr <= at] if s else []
    if not insns or insns[-1].addr != at:
        return None
    j = len(insns) - 1
    while j is not None:
        j, _ = writer(c, insns, j, reg)
        d = None if j is None else c.of(insns[j])[0]
        if d is None or d.mnemonic != MN.MOV or d.op1_kind != KIND.REGISTER or ix.RegisterExt.size(d.op0_register) < 4:
            break
        reg = full(d.op1_register)  # a copy: what was put into the register it is made from
    return None if j is None else _number(c, insns[j])


VALUE = re.compile(r"(1st|2nd|3rd|4th|5th|6th) (\w+) = (.*?)(?:: |;|$)")


def received(c: Code, insns: list, text: str):
    """The numbers in the call lines of values.view, beside what the code before the call loads."""
    at = {i.addr: k for k, i in enumerate(insns)}
    order = [getattr(ix.Register, r) for r in (WIN if c.b.format in ("PE32+", "COFF") else SYSV)]
    for m in filter(None, map(VCALL.match, text.splitlines())):
        k = at.get(int(m[1], 16))
        if k is None:
            yield int(m[1], 16), m[2], "not an instruction of this function", "stated"
            continue
        for a in VALUE.finditer(m[2]):
            reg = order[ORD.index(a[1])]
            v = _loaded(c, insns[k].addr, reg)
            says = [int(x, 0) if NUMBER.fullmatch(x) else None for x in a[3].split(" = ")]
            wrong = f"the code before it loads {v if v is None else hex(v)}" if REGS[a[2]] != reg or \
                v is not None and any(x is None or (x - v) % (1 << 32) for x in says) else None
            if "rsp0" in a[3] and m[2][a.end():].startswith("not from its arguments"):
                wrong = "a place on the stack may hold an argument"
            yield insns[k].addr, a[0], wrong, "stated"


# ------------------------------------------------------------------ parameters, from debug information
def parameters(path: str) -> dict[int, int]:
    """Function address -> how many integer registers its parameters take, for the functions whose parameters
    are all scalars; from DWARF. The compiler may have dropped or reordered those of a static function."""
    from elftools.elf.elffile import ELFFile
    out: dict[int, int] = {}
    with open(path, "rb") as fh:
        elf = ELFFile(fh)
        if not elf.has_dwarf_info():
            return out
        for cu in elf.get_dwarf_info().iter_CUs():
            for die in cu.iter_DIEs():
                if die.tag == "DW_TAG_subprogram" and "DW_AT_low_pc" in die.attributes:
                    n = _scalars(die)
                    if n is not None:
                        out[die.attributes["DW_AT_low_pc"].value] = n
    return out


def _scalars(die, static: bool = False) -> int | None:
    src = die.get_DIE_from_attribute("DW_AT_abstract_origin") if "DW_AT_abstract_origin" in die.attributes else die
    kids = list(die.iter_children())
    if any(k.tag == "DW_TAG_unspecified_parameters" for k in [*kids, *src.iter_children()]):
        return None
    if not static and "DW_AT_external" not in src.attributes and "DW_AT_external" not in die.attributes:
        return None  # a static function: gcc may pass its parameters otherwise than declared
    n = 0
    for k in kids:
        if k.tag != "DW_TAG_formal_parameter":
            continue
        t = k.get_DIE_from_attribute("DW_AT_abstract_origin") if "DW_AT_abstract_origin" in k.attributes else k
        while "DW_AT_type" in t.attributes:
            t = t.get_DIE_from_attribute("DW_AT_type")
            if t.tag not in ("DW_TAG_typedef", "DW_TAG_const_type", "DW_TAG_volatile_type", "DW_TAG_restrict_type"):
                break
        if t.tag in ("DW_TAG_structure_type", "DW_TAG_union_type", "DW_TAG_class_type"):
            return None
        if t.tag == "DW_TAG_base_type" and t.attributes["DW_AT_encoding"].value == 4:  # a float
            return None
        n += 1
    return n


VCALL = re.compile(r"^(0x[0-9a-f]+): call \S+  ; \{(.*)\}$")


def extra(c: Code, insns: list, text: str, params: dict[int, int], form) -> list:
    """Registers a call line names that the callee, by its debug information, has no parameter for."""
    at = {i.addr: i for i in insns}
    out = []
    for m in filter(None, map(form.match, text.splitlines())):
        ins = at.get(int(m[1], 16))  # a call in code moved out of the function's own range is not looked at
        n = params.get(ins.target) if ins is not None else None
        if n is None:
            continue
        for part in re.split(r"[;,] (?=\d(?:st|nd|rd|th) )", m[2]):
            pos = ORD.index(part.split(" ", 1)[0]) + 1
            out.append((int(m[1], 16), part, f"the function called takes {n}" if pos > n else None, "stated"))
    return out


NEVER_NOTE = re.compile(r"^(0x[0-9a-f]+): .*\{never returns")


def never(c: Code, insns: list, text: str, starts: set[int]):
    """Each "never returns" note on a call of a function here: no way through it may lead to a return."""
    at = {i.addr: i for i in insns}
    for m in filter(None, map(NEVER_NOTE.match, text.splitlines())):
        t = at[int(m[1], 16)].target
        if t is None or t not in starts or t in c.b.plt_names():
            continue
        hi = min((x for x in starts if x > t), default=t + LONG)
        ways = Ways(c, t, hi, starts)
        why = "a path in it returns, or goes on elsewhere" if ways.rets or ways.out or ways.open else None
        if why is None and t in c.b.lsda and any(i.flow == "ret" for i in c.b.decode(t, hi)):
            why = "it has an exception handler, and a return that no other way leads to"
        yield int(m[1], 16), m[0], why, "stated"


def _reads(c: Code, t: int) -> set[int]:
    """The argument registers that some path from t reads before writing them, up to its first call. A push only keeps
    the value, and `sbb edx, edx` gives the same whatever edx held."""
    if t in c.reads:
        return c.reads[t]
    got, seen, work = set(), set(), [(t, frozenset(getattr(ix.Register, r) for r in SYSV))]
    while work and len(seen) < 5000:
        a, whole = work.pop()
        if (a, whole) in seen or not whole:
            continue
        seen.add((a, whole))
        ins = next(iter(c.b.decode(a, a + 15)), None)
        if ins is None or ins.flow not in ("other", "jump", "cjump") or c.b.reloc_in(ins):
            continue
        d, wrote, _ = c.of(ins)
        same = d.op_count == 2 and d.op1_kind == KIND.REGISTER and d.op0_kind == KIND.REGISTER and d.op0_register == d.op1_register
        if d.mnemonic not in (MN.PUSH, MN.NOP) and not (d.mnemonic == MN.SBB and same):
            got |= {full(u.register) for u in INFO.info(d).used_registers() if u.access not in (ACC.WRITE, ACC.COND_WRITE)} & whole
        whole -= set(wrote)
        work += [(n, whole) for n in ((ins.target,) if ins.flow == "jump" else (ins.end, ins.target) if ins.flow == "cjump"
                                      else (ins.end,)) if n is not None]
    c.reads[t] = got
    return got


def left_out(c: Code, insns: list, text: str, starts: set[int]):
    """Each argument register that the function called is seen to read and the lines just above the call set: the
    call's note must have it."""
    order = [getattr(ix.Register, r) for r in (WIN if c.b.format in ("PE32+", "COFF") else SYSV)]
    said = {int(m[1], 16): {p.split(" ", 1)[0] for p in m[2].split(", ")} for m in map(CALL.match, text.splitlines()) if m}
    for k, ins in enumerate(insns):
        if ins.flow != "call" or ins.target not in starts or ins.target in c.b.plt_names() or c.b.reloc_in(ins):
            continue
        for n, reg in enumerate(order):
            if reg not in _reads(c, ins.target):
                continue
            j, _ = writer(c, insns, k, reg)
            if j is not None and k - j <= NEAR:
                yield ins.addr, f"{ORD[n]} set by `{insns[j].text}`", None if ORD[n] in said.get(ins.addr, ()) else \
                    "the note leaves it out, and the function called reads it", "stated"


READS = re.compile(r"^(0x[0-9a-f]+): .*\{reads only ([a-z0-9, ]+)\}")


def reads_all(c: Code, insns: list, text: str):
    """Each "reads only" note: it must name every register the function is seen to read."""
    at = {i.addr: i for i in insns}
    for m in filter(None, map(READS.match, text.splitlines())):
        left = _reads(c, at[int(m[1], 16)].target) - {REGS[r] for r in m[2].split(", ")}
        yield int(m[1], 16), m[2], "the function called also reads " + ", ".join(
            r.lower() for r in SYSV if getattr(ix.Register, r) in left) if left else None, "stated"


def reads_only(insns: list, text: str, params: dict[int, int]) -> list:
    """The registers a "reads only" note of --facts more names, beside the parameters the callee has."""
    at = {i.addr: i for i in insns}
    out = []
    for m in filter(None, map(READS.match, text.splitlines())):
        n = params.get(at[int(m[1], 16)].target)
        if n is not None:
            high = max(SYSV.index(r.upper()) for r in m[2].split(", ")) + 1
            out.append((int(m[1], 16), m[2], f"the function called takes {n}" if high > n else None, "stated"))
    return out


def check(path: str, dwarf: bool = True, more: bool = False):
    """Yield (kind, function, address, statement, None or why it is wrong, stated or silent)."""
    b = open_binary(path)
    c = Code(b)
    store = EvidenceStore(connect(":memory:"), b.sha256)
    tools = Tools(b, store)
    tools.more = more
    starts = {f.lo for f in inventory(b) if f.kind == "func" and ".cold" not in f.name
              and f.source not in ("after-padding", "data-pointer", "pointer")} | set(b.plt_names())
    c.lands |= starts
    read = parameters if b.bitness == 64 else stackcheck.words
    params = read(path) if dwarf and b.format.startswith("ELF") else {}

    def text(ids) -> str:
        return "\n".join(store.get(i)["text"] for i in ([ids] if isinstance(ids, str) else ids))
    for f in inventory(b):
        if f.kind != "func" or f.hi - f.lo > LONG:
            continue
        insns = b.decode(f.lo, f.hi)
        if not insns:
            continue
        rows = [("condition", r) for r in conditions(c, insns, text(tools.cfg_view(f.lo)))]
        dis = text(tools.disasm_range(f.lo, f.hi))
        if b.bitness == 64:
            rows += [("argument note", r) for r in arguments(c, insns, dis)]
            rows += [("argument note, extra", r) for r in extra(c, insns, dis, params, CALL)]
            rows += [("argument set and read", r) for r in left_out(c, insns, dis, starts)]
            rows += [("reads only, extra", r) for r in reads_only(insns, dis, params)]
            rows += [("reads only", r) for r in reads_all(c, insns, dis)]
            rows += [("never returns", r) for r in never(c, insns, dis, starts)]
            vid = tools.values_view(f.lo)
            if vid is not None:
                val = store.get(vid)["text"]
                rows += [("return line", r) for r in returns(c, f, val, starts)]
                rows += [("values call line", r) for r in received(c, insns, val)]
                rows += [("values call line, extra", r) for r in extra(c, insns, val, params, VCALL)]
        else:
            rows += [("stack argument note", r) for r in stackcheck.notes(c, insns, dis)]
            rows += [("stack argument note, extra", r) for r in stackcheck.extra(insns, dis, params)]
        yield f, [(kind, *r) for kind, r in rows]


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("binaries", nargs="+")
    ap.add_argument("--list", action="store_true", help="print every wrong statement")
    ap.add_argument("--more", action="store_true", help="read the evidence as `maid run --facts more` shows it")
    ap.add_argument("--jsonl", help="write every wrong statement to this file")
    a = ap.parse_args()
    said, wrong, silent = collections.Counter(), collections.Counter(), collections.Counter()
    funcs = bad_funcs = 0
    out = open(a.jsonl, "w") if a.jsonl else None
    for path in a.binaries:
        for f, rows in check(path, more=a.more):
            funcs += 1
            bad = [r for r in rows if r[3] is not None]
            bad_funcs += any(not r[0].endswith("extra") for r in bad)
            for kind, *_, how in rows:
                said[kind] += 1
                silent[kind] += how == "silent"
            for kind, addr, statement, why, _ in bad:
                wrong[kind] += 1
                if a.list:
                    print(f"{os.path.basename(path)} {f.name} {addr:#x} {kind}: {statement}\n    {why}")
                if out:
                    out.write(json.dumps({"binary": os.path.basename(path), "function": f.name, "lo": f.lo, "addr": addr,
                                          "kind": kind, "says": statement, "why": why}) + "\n")
    for kind in sorted(said):
        note = f", {silent[kind]} say nothing" if silent[kind] else ""
        print(f"{kind}: {wrong[kind]} wrong of {said[kind]}{note}")
    print(f"functions shown a wrong condition, argument or return: {bad_funcs} of {funcs}")
    return 1 if sum(n for k, n in wrong.items() if not k.endswith("extra")) else 0


if __name__ == "__main__":
    sys.exit(main())
