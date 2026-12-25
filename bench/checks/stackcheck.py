"""The argument notes of 32-bit calls (stackargs.py), checked for viewcheck.py by running the code above the call.

maid reads back from the call; this goes forward, from the last place the code can be entered to the call, and
keeps what each register and each word written holds, as a sum of what the registers held at the start, of what
was loaded, and of numbers. A note is then a sentence about that state: the word it numbers must hold what the
note says it holds, now or at the address the note gives. With debug information (`words`) the note must not number
more words than the function called has parameters for. No code is shared with what writes the notes.
"""

from __future__ import annotations

import re

import iced_x86 as ix

MN, KIND, ACC, REG = ix.Mnemonic, ix.OpKind, ix.OpAccess, ix.Register
WRITE = {ACC.WRITE, ACC.READ_WRITE, ACC.COND_WRITE, ACC.READ_COND_WRITE}
INFO = ix.InstructionInfoFactory()
ENDS = ("call", "icall", "jump", "ijump", "cjump", "ret", "invalid")
R32 = {n.lower(): getattr(REG, n) for n in ("EAX", "EBX", "ECX", "EDX", "ESI", "EDI", "EBP", "ESP")}
NAME = {v: k for k, v in R32.items()}
MASK = 0xFFFFFFFF

NOTE = re.compile(r"^(0x[0-9a-f]+): .*\{((?:args (?:in registers|by 4-byte stack word)|4-byte words on the stack at the call)[^{}]*)\}")
ITEM = re.compile(r"(?:(\d+)(?:st|nd|rd|th)|(e[acd]x)) (?:(?:in part )?computed at (0x[0-9a-f]+)|= (.*?)(?: as it was at (0x[0-9a-f]+))?)$")


class Sum(dict):
    """{what: factor}, with the number under None; two are equal when they are the same mod 2**32."""

    def plus(self, other: dict, k: int = 1) -> "Sum":
        out = Sum(self)
        for t, f in other.items():
            out[t] = (out.get(t, 0) + f * k) & MASK
            if not out[t]:
                del out[t]
        return out


def num(v: int) -> Sum:
    return Sum({None: v & MASK} if v & MASK else {})


class State:
    def __init__(self):
        self.regs = {r: Sum({("reg", r): 1}) for r in NAME}
        self.mem: list[tuple[Sum, int, Sum]] = []  # (address, bytes, value), oldest first

    def copy(self) -> "State":
        s = State()
        s.regs, s.mem = dict(self.regs), list(self.mem)
        return s

    def load(self, at: Sum, size: int, seg: int = 0) -> Sum:
        for a, n, v in reversed(self.mem):
            d = a.plus(at, -1)
            if set(d) <= {None}:
                gap = d.get(None, 0)
                gap = gap - (1 << 32) if gap >> 31 else gap
                if gap == 0 and n == size:
                    return v
                if gap < size and -gap < n:
                    return Sum({("mixed", len(self.mem), tuple(sorted(at.items(), key=repr))): 1})
        return Sum({("mem", seg, size, tuple(sorted(at.items(), key=repr))): 1})


def address(s: State, base: int, index: int, scale: int, disp: int) -> Sum:
    out = num(disp)
    if base != REG.NONE:
        out = out.plus(s.regs.get(base, {("?", base): 1}))
    if index != REG.NONE:
        out = out.plus(s.regs.get(index, {("?", index): 1}), scale)
    return out


def step(s: State, at: int, d) -> list[Sum]:
    """Runs one instruction; the values it wrote."""
    def mem_at() -> Sum:
        return address(s, d.memory_base, d.memory_index, d.memory_index_scale, d.memory_displacement)

    def seg() -> int:
        return d.memory_segment if d.memory_segment in (REG.FS, REG.GS) else 0

    def operand(k: int) -> Sum | None:
        kind = d.op_kind(k)
        if kind == KIND.REGISTER:
            return s.regs.get(d.op_register(k))
        if kind == KIND.MEMORY:
            size = ix.MemorySizeInfo(d.memory_size).size
            return s.load(mem_at(), 4, seg()) if size == 4 and d.mnemonic != MN.LEA else None
        return num(d.immediate(k))
    esp = s.regs[REG.ESP]
    unknown = Sum({("op", at): 1})
    m, wrote = d.mnemonic, []
    if m == MN.PUSH and d.stack_pointer_increment == -4:
        v = operand(0) or (num(0) if d.op0_kind not in (KIND.REGISTER, KIND.MEMORY) or operand(0) is not None else unknown)
        s.regs[REG.ESP] = esp.plus(num(-4))
        s.mem.append((s.regs[REG.ESP], 4, v))
        return [v]
    if m == MN.POP and d.op0_kind == KIND.REGISTER and d.op0_register in NAME:
        v = s.load(esp, 4)
        s.regs[REG.ESP] = esp.plus(num(4))
        s.regs[d.op0_register] = v
        return [v]
    info = INFO.info(d)
    stores = [(address(s, u.base, u.index, u.scale, u.displacement), ix.MemorySizeInfo(u.memory_size).size)
              for u in info.used_memory() if u.access in WRITE and u.segment not in (REG.FS, REG.GS)]
    value = unknown
    same = d.op_count == 2 and d.op0_kind == d.op1_kind == KIND.REGISTER and d.op0_register == d.op1_register
    if m == MN.MOV:
        got = operand(1)
        value = unknown if got is None else got
    elif m == MN.LEA:
        value = mem_at()
    elif m in (MN.XOR, MN.SUB) and same:
        value = num(0)
    elif m in (MN.ADD, MN.SUB) and d.op0_kind == KIND.REGISTER and d.op1_kind not in (KIND.REGISTER, KIND.MEMORY) \
            and d.op0_register in NAME:
        value = s.regs[d.op0_register].plus(num(d.immediate(1)), 1 if m == MN.ADD else -1)
    elif m in (MN.MOVZX, MN.MOVSX) and d.op1_kind == KIND.MEMORY:
        value = s.load(mem_at(), ix.MemorySizeInfo(d.memory_size).size, seg())
    elif m in (MN.MOVZX, MN.MOVSX):
        value = part_of(s, d.op1_register)
    for u in info.used_registers():
        r = ix.RegisterExt.full_register32(u.register)
        if u.access in WRITE and r in NAME:
            whole = d.op_count and d.op0_kind == KIND.REGISTER and u.register == d.op0_register == r
            if r == REG.ESP and d.is_stack_instruction and not whole:
                s.regs[r] = esp.plus(num(d.stack_pointer_increment))
            else:
                s.regs[r] = value if whole else Sum({("op", at, r): 1})
            wrote.append(s.regs[r])
    for a, n in stores:
        v = value if n == 4 and d.op0_kind == KIND.MEMORY else unknown
        for k in range(max(1, (n + 3) // 4)):  # a wide store fills several words
            s.mem.append((a.plus(num(4 * k)), min(4, n) or 4, v))
        wrote.append(v)
    return wrote


PARTS = {n.lower(): getattr(REG, n) for n in ("AL", "BL", "CL", "DL", "AH", "BH", "CH", "DH", "AX", "BX", "CX", "DX",
                                             "SI", "DI", "BP", "SP")}


def part_of(s: State, reg: int) -> Sum:
    """The low byte or half of a register, by what the register holds."""
    whole = s.regs[ix.RegisterExt.full_register32(reg)]
    return Sum({("part", reg, tuple(sorted(whole.items(), key=repr))): 1})


def said_value(s: State, said: str) -> Sum | None:
    if said in PARTS:
        return part_of(s, PARTS[said])
    m = re.fullmatch(r"value at (?:(fs|gs):)?\[(.+)\]", said)
    text = m[2] if m else re.sub(r"^address (?:of stack )?", "", said)
    out = num(0)
    for sign, term in re.findall(r"([+-]?)([^+-]+)", text):
        t = re.fullmatch(r"(e\w\w)(?:\*(\d))?", term)
        if t and t[1] in R32 and sign != "-":
            out = out.plus(s.regs[R32[t[1]]], int(t[2] or 1))
        elif re.fullmatch(r"0x[0-9a-f]+|\d+", term):
            out = out.plus(num(int(term, 0)), -1 if sign == "-" else 1)
        else:
            return None
    return out if not m else (s, out, {"fs": REG.FS, "gs": REG.GS}.get(m[1], 0))


def holds(state: State, said: str, value: Sum) -> bool | None:
    got = said_value(state, said)
    if got is None:
        return None
    if isinstance(got, tuple):  # what a load gives may be a word, or part of one put into a register by movzx
        return any(got[0].load(got[1], n, got[2]) == value for n in (4, 2, 1))
    return got == value


def notes(c, insns: list, text: str):
    """(address, statement, None or why it is wrong, "stated") for each word and register a note names."""
    at = {i.addr: k for k, i in enumerate(insns)}
    for m in filter(None, map(NOTE.match, text.splitlines())):
        k = at[int(m[1], 16)]
        j = k
        while j > 0 and insns[j].addr not in c.lands and insns[j - 1].flow not in ENDS:
            j -= 1
        s, before, wrote = State(), {}, {}
        # what a register may hold in position-independent code: the GOT's address, or where the last call returned to
        got = {x.addr for x in c.b.sections if x.name.startswith(".got")} | {insns[j].addr}
        for ins in insns[j:k]:
            before[ins.addr] = s.copy()
            wrote[ins.addr] = step(s, ins.addr, c.b.machine(ins.addr))
        for part in (p for kind in m[2].split("; ") for p in kind.split(": ", 1)[1].split(", ")):
            i = ITEM.match(part)
            yield insns[k].addr, part, _wrong(s, before, wrote, i, got) if i else "not a form this check reads", "stated"


def _wrong(s: State, before: dict, wrote: dict, i, got: set[int]) -> str | None:
    value = s.load(s.regs[REG.ESP].plus(num(4 * (int(i[1]) - 1))), 4) if i[1] else s.regs[R32[i[2]]]
    if " in part computed at " in i[0]:
        word, a = s.regs[REG.ESP].plus(num(4 * (int(i[1]) - 1))), int(i[3], 16)
        for to, n, v in reversed(s.mem):
            gap = to.plus(word, -1)
            if set(gap) <= {None} and (gap.get(None, 0) < 4 or -gap.get(None, 0) & MASK < n):
                return None if v in wrote.get(a, ()) else "another store was the last"
        return "nothing is stored there"
    if i[3] or " computed at " in (i[4] or ""):
        a = int((i[3] or i[4].rsplit(" ", 1)[1]), 16)
        return None if value in wrote.get(a, ()) else f"what it holds was not made at {a:#x}"
    if i[4].startswith("address 0x") and set(value) - {None}:  # made from one of `got` in a register
        regs = [t for t in value if t is not None]
        ok = len(regs) == 1 and value[regs[0]] == 1 and (int(i[4][8:], 16) - value.get(None, 0)) & MASK in got
        return None if ok else f"it holds {dict(value)}"
    then = s
    if i[5]:
        then = before.get(int(i[5], 16))
        if then is None:
            return "that address is not in the code that leads only to the call"
    ok = holds(then, i[4], value)
    return None if ok else "not a form this check reads" if ok is None else f"it holds {dict(value)}"


# ------------------------------------------------------------------ parameters, from debug information
def _size(t) -> int | None:
    while t.tag in ("DW_TAG_typedef", "DW_TAG_const_type", "DW_TAG_volatile_type", "DW_TAG_restrict_type", "DW_TAG_atomic_type"):
        if "DW_AT_type" not in t.attributes:
            return None
        t = t.get_DIE_from_attribute("DW_AT_type")
    if t.tag in ("DW_TAG_pointer_type", "DW_TAG_reference_type", "DW_TAG_rvalue_reference_type"):
        return 4
    n = t.attributes.get("DW_AT_byte_size")
    return n.value if n is not None else None


def words(path: str) -> dict[int, int]:
    """Function address -> the 4-byte words its declared parameters take, the place of a returned struct included."""
    from elftools.elf.elffile import ELFFile
    out: dict[int, int] = {}
    with open(path, "rb") as fh:
        elf = ELFFile(fh)
        if not elf.has_dwarf_info():
            return out
        for cu in elf.get_dwarf_info().iter_CUs():
            for die in cu.iter_DIEs():
                if die.tag == "DW_TAG_subprogram" and "DW_AT_low_pc" in die.attributes:
                    n = _declared(die)
                    if n is not None:
                        out[die.attributes["DW_AT_low_pc"].value] = n
    return out


def _origin(die, attr: str):
    """The DIE that has attr: this one, or the one it was made from or declared by."""
    while attr not in die.attributes:
        up = next((a for a in ("DW_AT_abstract_origin", "DW_AT_specification") if a in die.attributes), None)
        if up is None:
            return None
        die = die.get_DIE_from_attribute(up)
    return die


def _declared(die) -> int | None:
    n, d = 0, die
    while True:
        if any(k.tag == "DW_TAG_unspecified_parameters" for k in d.iter_children()):
            return None
        up = next((a for a in ("DW_AT_abstract_origin", "DW_AT_specification") if a in d.attributes), None)
        if up is None:
            break
        d = d.get_DIE_from_attribute(up)
    # a copy of a function may leave out what it does not use: the parameters are those of the original
    kids = [k for k in d.iter_children() if k.tag == "DW_TAG_formal_parameter"]
    for k in kids or [k for k in die.iter_children() if k.tag == "DW_TAG_formal_parameter"]:
        t = _origin(k, "DW_AT_type")
        size = None if t is None else _size(t.get_DIE_from_attribute("DW_AT_type"))
        if size is None:
            return None
        n += (size + 3) // 4
    r = _origin(die, "DW_AT_type")
    if r is not None:
        t = r.get_DIE_from_attribute("DW_AT_type")
        while t.tag in ("DW_TAG_typedef", "DW_TAG_const_type", "DW_TAG_volatile_type") and "DW_AT_type" in t.attributes:
            t = t.get_DIE_from_attribute("DW_AT_type")
        n += t.tag in ("DW_TAG_structure_type", "DW_TAG_union_type", "DW_TAG_class_type") or \
            t.tag == "DW_TAG_base_type" and t.attributes["DW_AT_encoding"].value == 3  # _Complex
    return n


def extra(insns: list, text: str, declared: dict[int, int]) -> list:
    """The words a note says are arguments, beside those the callee's parameters take by its debug information."""
    at = {i.addr: i for i in insns}
    out = []
    for m in filter(None, map(NOTE.match, text.splitlines())):
        n = declared.get(at[int(m[1], 16)].target)
        if n is None or "stack word: " not in m[2]:
            continue
        for w in re.findall(r"(?:, |: )(\d+)(?:st|nd|rd|th) ", m[2].split("stack word", 1)[1]):
            out.append((int(m[1], 16), f"word {w}", f"the function called takes {n}" if int(w) > n else None, "stated"))
    return out
