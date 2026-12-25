"""What one instruction reads and changes, from the decoder's register and memory data (cfg.py, glosses.py).

A statement about an operand ("rsi = [rbx+8]", "eax > 3") is made from the instruction that read it, and is
shown at a later one. It holds there only if nothing in between changed the operand. Read off the text, that
question has too many exceptions: `cdq` writes edx without naming it, `mov dh, 2` changes part of edx,
`movups [rsp], xmm0` stores sixteen bytes and does not say so.
"""

from __future__ import annotations

import iced_x86 as ix

READS = {ix.OpAccess.READ, ix.OpAccess.READ_WRITE, ix.OpAccess.COND_READ, ix.OpAccess.READ_COND_WRITE}
WRITES = {ix.OpAccess.WRITE, ix.OpAccess.READ_WRITE, ix.OpAccess.COND_WRITE, ix.OpAccess.READ_COND_WRITE}
_INFO = ix.InstructionInfoFactory()
_NAMES = {getattr(ix.Register, n): n.lower() for n in dir(ix.Register) if n[:1].isupper() and n != "NONE"}
_NAMES |= {getattr(ix.Register, f"R{k}L"): f"r{k}b" for k in range(8, 16)}
_FPU = range(ix.Register.ST0, ix.Register.ST0 + 8)
_SEGS = (ix.Register.FS, ix.Register.GS)
PC = (ix.Register.NONE, ix.Register.RIP, ix.Register.EIP)


def name(reg: int) -> str:
    """The register as the disassembly writes it."""
    if reg in _FPU:
        return "st" if reg == ix.Register.ST0 else f"st({reg - ix.Register.ST0})"
    return _NAMES.get(reg, "?")


def written(d) -> set[int]:
    """The registers an instruction may change, each as the widest one it is part of, named among its operands
    or not. One that moves the x87 stack changes what every st(i) means."""
    regs = {ix.RegisterExt.full_register(u.register) for u in _INFO.info(d).used_registers() if u.access in WRITES}
    if d.fpu_stack_increment_info().writes_top:
        regs.update(_FPU)
    return regs


def stores(d) -> list:
    """The memory an instruction may write, but for what a push or a call puts below the stack pointer."""
    return [m for m in _INFO.info(d).used_memory() if m.access in WRITES
            and not (d.stack_pointer_increment < 0 and ix.RegisterExt.full_register(m.base) == ix.Register.RSP)]


def _place(m) -> tuple:
    def full(r: int) -> int:
        return 0 if r in PC else ix.RegisterExt.full_register(r)
    return m.segment if m.segment in _SEGS else 0, full(m.base), full(m.index), m.scale if m.index else 1


def _signed(v: int) -> int:
    return v - (1 << 64) if v >> 63 else v


def meet(m, n) -> bool:
    """Whether the memory two instructions use may have a byte in common, when the registers in both addresses hold
    the same values. True for two addresses made from different registers: nothing here shows they are apart."""
    if _place(m) != _place(n):
        return (m.segment in _SEGS) == (n.segment in _SEGS)
    size = [ix.MemorySizeInfo(x.memory_size).size or 1 << 20 for x in (m, n)]
    a, c = _signed(m.displacement), _signed(n.displacement)
    return a < c + size[1] and c < a + size[0]


def named(d, skip_first: bool = False) -> dict[int, str]:
    """The registers among an instruction's operands and in its address: widest register -> its name there."""
    out: dict[int, str] = {}
    for k in range(d.op_count):
        kind = d.op_kind(k)
        if kind == ix.OpKind.REGISTER:
            regs = () if skip_first and not k else (d.op_register(k),)
        elif kind == ix.OpKind.MEMORY:
            regs = tuple(r for r in (d.memory_base, d.memory_index) if r not in PC)
        else:
            continue
        for r in regs:
            out.setdefault(ix.RegisterExt.full_register(r), name(r))
    return out


def loads(d) -> list:
    """The memory an instruction reads through its operands (not what a pop takes off the stack)."""
    return [m for m in _INFO.info(d).used_memory() if m.access in READS and d.stack_pointer_increment <= 0]


def changed(b, insns: list, j: int, k: int, skip_first: bool = False) -> tuple[list[str], bool]:
    """What insns[j] read that an instruction after it and before insns[k] changes, or may change: the names of
    registers, and whether the memory it read is stored to. skip_first: its first operand is where it writes."""
    d = b.machine(insns[j].addr)
    if d is None:
        return [], False
    regs = named(d, skip_first)
    mem = loads(d) if d.mnemonic != ix.Mnemonic.LEA else []
    gone: set[int] = set()
    lost = False
    for ins in insns[j + 1:k]:
        x = b.machine(ins.addr)
        if x is None:
            return list(regs.values()), bool(mem)
        gone |= written(x)
        lost = lost or any(meet(m, n) for m in mem for n in stores(x))
    return [n for r, n in regs.items() if r in gone], lost
