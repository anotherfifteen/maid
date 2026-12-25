#!/usr/bin/env python3
"""Are the facts maid computes true? Reads the evidence text a writer is shown and judges it by the decoder.

maid tells its models what code can compute: under which condition a branch is taken (cfg.view), what each
argument register holds at a call (the {args: ...} notes of disasm.range, the call lines of values.view), what
a function returns (values.view). A small model repeats such a line, and the gate lets it pass, because the
line is evidence. So a wrong line is worse than no line. This script takes the text apart and checks each
statement against iced-x86's flag and register data, sharing no code with what wrote conditions and notes. Of a
return line it checks only that no way out of the function is left out, by the executor's own list of paths:
whether the value itself is right is for tests/test_symex_diff.py.

    python bench/checks/viewcheck.py BINARY [BINARY ...]          # counts, one line per kind of statement
    python bench/checks/viewcheck.py --list BINARY                # and every wrong statement
    python bench/checks/viewcheck.py --jsonl out.jsonl BINARY     # the same, one JSON object a line

With pyelftools and a build that has debug information (-g) it also counts the registers named at calls to
functions that have no such parameter. No program is run and no model is called.
"""

from __future__ import annotations

import argparse
import collections
import json
import os
import re
import sys

import iced_x86 as ix

from maid import symex
from maid.binary import open_binary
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
ENDS = ("call", "icall", "jump", "ijump", "cjump", "ret")
ORD = ("1st", "2nd", "3rd", "4th", "5th", "6th")
SYSV = ("RDI", "RSI", "RDX", "RCX", "R8", "R9")
WIN = ("RCX", "RDX", "R8", "R9")
COPY = {"mov", "movzx", "movsx", "movsxd", "movabs", "lea"}
FLOAT = re.compile(r"^v?u?comis[sd]$|^fu?comip?$")
LONG = 0x8000  # bytes of a function: longer ones are left out, for time

REGS = {}
for _n in dir(ix.Register):
    if re.fullmatch(r"[A-Z][A-Z0-9]*", _n) and _n != "NONE":
        REGS[_n.lower()] = ix.RegisterExt.full_register(getattr(ix.Register, _n))
REGS |= {f"r{k}b": REGS[f"r{k}"] for k in range(8, 16)}  # iced calls it r8l
GPR = {getattr(ix.Register, n) for n in ("RAX", "RBX", "RCX", "RDX", "RSI", "RDI", "RBP", "RSP",
                                         *(f"R{k}" for k in range(8, 16)))}


SLOT = re.compile(r"\[(\w+)([+-]0x[0-9a-f]+)?\]")


def overlap(a: str, b: str) -> bool:
    """Whether a store to operand b changes what operand a names: the same base register, and bytes in common.
    Two different bases may meet too; that is not counted, since nothing here shows it."""
    x, y = SLOT.search(a), SLOT.search(b)
    if not x or not y or x[1] != y[1]:
        return False
    at = [int(m[2] or "0", 16) for m in (x, y)]
    return at[0] < at[1] + _width(b) and at[1] < at[0] + _width(a)


def _width(op: str) -> int:
    m = re.search(r"\b(byte|word|dword|qword|xmmword|ymmword) ptr", op)
    return {"byte": 1, "word": 2, "dword": 4, "qword": 8, "xmmword": 16, "ymmword": 32}[m[1]] if m else 8


def named(text: str) -> set:
    """The general registers a piece of text names, as 64-bit registers."""
    return {REGS[w] for w in re.findall(r"[a-z][a-z0-9]*", text) if w in REGS} & GPR


class Code:
    """One binary, with each instruction's flags, registers and memory use as the decoder gives them."""

    def __init__(self, b):
        self.b = b
        self.seen: dict[int, tuple] = {}
        jumps = {i.target for part in b.sweep().values() for i in part if i.flow in ("jump", "cjump")}
        self.lands = jumps | {t for d in b.jump_table_details().values() for t in d.targets}

    def of(self, ins) -> tuple:
        """(decoded instruction, {full register: access} it writes, whether it writes memory)."""
        if ins.addr not in self.seen:
            d = ix.Decoder(self.b.bitness, self.b.read(ins.addr, ins.length), ip=ins.addr).decode()
            info = INFO.info(d)
            regs = {ix.RegisterExt.full_register(u.register): u.access for u in info.used_registers() if u.access in WRITE}
            self.seen[ins.addr] = d, regs, any(m.access in WRITE for m in info.used_memory())
        return self.seen[ins.addr]


# ------------------------------------------------------------------ branch conditions
IF = re.compile(r"^(0x[0-9a-f]+): if \((.*)\) goto ")
AFTER = re.compile(r"^(?:result of (.+) (?:==|!=|<|>=) 0|j\w+ after (.+))$")


def conditions(c: Code, insns: list, text: str):
    """(address, statement, None when it holds or why not, "stated" or "silent") for each `if (...)` line."""
    at = {i.addr: k for k, i in enumerate(insns)}
    for m in filter(None, map(IF.match, text.splitlines())):
        k, said = at[int(m[1], 16)], m[2]
        if "stack canary" in said:
            continue  # decided by where the branch goes, not by the operands
        need = c.of(insns[k])[0].rflags_read & STATUS
        setter, why = None, "nothing before it in the block sets them"
        for j in range(k - 1, -1, -1):
            if insns[j + 1].addr in c.lands:
                why = "another path joins between the two"
                break
            if insns[j].flow in ENDS:
                why = "a call or a jump lies between"
                break
            got = c.of(insns[j])[0].rflags_modified & need
            if got:
                setter, why = (insns[j], None) if got == need else (None, "two instructions each set part of them")
                break
        if re.fullmatch(r"flags \(j\w+\) taken|j\w+ taken", said):
            yield insns[k].addr, said, None, "silent"
            continue
        if setter is None:
            yield insns[k].addr, said, f"a condition is stated, but {why}", "stated"
            continue
        am = AFTER.match(said)
        if am:
            ok = (am[1] or am[2]) == setter.text
            if ok and am[1] and re.search(r"\bs[ha][lr] .*, cl$", setter.text):
                yield insns[k].addr, said, "a shift by cl leaves the flags alone when cl is 0", "stated"
            else:
                yield insns[k].addr, said, None if ok else f"the flags come from `{setter.text}`", "stated"
            continue
        if not (setter.mnemonic in ("cmp", "test") or FLOAT.match(setter.mnemonic)):
            yield insns[k].addr, said, f"a relation is stated, but the flags come from `{setter.text}`", "stated"
            continue
        ops = setter.text.split(" ", 1)[1]
        bad = None
        for x in insns[insns.index(setter) + 1:k]:
            _, regs, mem = c.of(x)
            if (set(regs) & named(ops) or mem and overlap(ops, x.text)) and "as it was at" not in said:
                bad = f"`{x.text}` comes between the compare and the jump and changes what it compared"
        if bad is None and FLOAT.match(setter.mnemonic) and "NaN" not in said and insns[k].mnemonic in ("jne", "jnz"):
            bad = "the jump is not taken when an operand is NaN, where != holds"
        yield insns[k].addr, said, bad, "stated"


# ------------------------------------------------------------------ argument notes on call lines
CALL = re.compile(r"^(0x[0-9a-f]+): .*\{args: (.*)\}")
ARG = re.compile(r"^(1st|2nd|3rd|4th|5th|6th) (\w+) (?:computed at (0x[0-9a-f]+)|= (.*?)(?: as it was at (0x[0-9a-f]+))?)$")


def arguments(c: Code, insns: list, text: str):
    at = {i.addr: k for k, i in enumerate(insns)}
    order = [getattr(ix.Register, r) for r in (WIN if c.b.format in ("PE32+", "COFF") else SYSV)]
    for m in filter(None, map(CALL.match, text.splitlines())):
        k = at[int(m[1], 16)]
        for part in m[2].split(", "):
            yield insns[k].addr, part, _argument(c, insns, k, part, order), "stated"


def _argument(c: Code, insns: list, k: int, part: str, order: list) -> str | None:
    m = ARG.match(part)
    if not m:
        return "not a form this check reads"
    reg = order[ORD.index(m[1])]
    if REGS.get(m[2]) != reg:
        return f"{m[2]} is not the {m[1]} argument's register"
    last = None
    for j in range(k - 1, -1, -1):
        if insns[j + 1].addr in c.lands:
            return "a jump lands between where the register is set and the call"
        if insns[j].flow in ENDS:
            return "the register is not set between the last jump or call and this one"
        if reg in c.of(insns[j])[1]:
            last = j
            break
    if last is None:
        return "nothing sets the register"
    by = insns[last]
    stamp = m[3] or m[5]
    if stamp and int(stamp, 16) != by.addr:
        return f"the last to write it is `{by.text}` at {by.addr:#x}"
    if m[3]:
        return None
    mn, _, ops = by.text.partition(" ")
    if c.of(by)[1][reg] in MAYBE:
        return f"`{by.text}` may leave the register as it was"
    zero = mn in ("xor", "sub") and len({o.strip() for o in ops.split(",")}) == 1
    if mn not in COPY and not zero:
        return f"`{by.text}` does not copy its operand, it computes from it"
    if m[5] or zero:
        return None
    src = ops.split(",", 1)[1]
    for x in insns[last + 1:k]:
        _, regs, mem = c.of(x)
        if set(regs) & named(src) or mn != "lea" and mem and overlap(src, x.text):
            return f"`{x.text}` changes the source before the call, and the note does not say so"
    return None


# ------------------------------------------------------------------ return lines
def returns(c: Code, f, text: str, ex):
    line = next((ln for ln in text.splitlines() if ln.startswith("; eax when it returns")), None)
    if line is None:
        return
    left = sorted({p.addr for p in ex.run(f.lo, f.lo, f.hi) if p.end == "tail"})
    missing = [a for a in left if f"ret@{a:#x}" not in line]
    yield f.lo, line, ("other paths end in a jump to another function and return what it returns: "
                       + ", ".join(f"{a:#x}" for a in missing[:4])) if missing else None, "stated"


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


def check(path: str, dwarf: bool = True):
    """Yield (kind, function, address, statement, None or why it is wrong, stated or silent)."""
    b = open_binary(path)
    c = Code(b)
    store = EvidenceStore(connect(":memory:"), b.sha256)
    tools = Tools(b, store)
    params = parameters(path) if dwarf and b.format.startswith("ELF") else {}
    ex = symex.Executor(b)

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
            vid = tools.values_view(f.lo)
            if vid is not None:
                val = store.get(vid)["text"]
                rows += [("return line", r) for r in returns(c, f, val, ex)]
                rows += [("values call line, extra", r) for r in extra(c, insns, val, params, VCALL)]
        yield f, [(kind, *r) for kind, r in rows]


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("binaries", nargs="+")
    ap.add_argument("--list", action="store_true", help="print every wrong statement")
    ap.add_argument("--jsonl", help="write every wrong statement to this file")
    a = ap.parse_args()
    said, wrong, silent = collections.Counter(), collections.Counter(), collections.Counter()
    funcs = bad_funcs = 0
    out = open(a.jsonl, "w") if a.jsonl else None
    for path in a.binaries:
        for f, rows in check(path):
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
