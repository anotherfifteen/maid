"""What a call in 32-bit code passes: the words it leaves on the stack, and the registers the callee reads.

The 64-bit note names registers, and how many of them count is asked of the callee (argregs.py). 32-bit code
passes arguments in 4-byte words from the stack pointer up, by `push` or by `mov [esp+N]`, and the same words
may be saved registers, padding, or arguments of a later call. So here too the callee is asked:

- how many words from its return address up it may read (`takes`), by following the distance of esp and of the
  registers copied from it to where esp was on entry. Whatever cannot be followed (the address of a parameter
  taken, as a function with any number of arguments does, or a stack pointer that is lost) gives no number;
- which of eax, ecx and edx it is seen to read before it writes them: fastcall, thiscall, and the convention of
  their own that compilers give static functions.

With a number the note is "{args by 4-byte stack word: 1st = 5, 2nd = esi}"; without one it says only what is
true of any call: "{4-byte words on the stack at the call, any stack arguments first: ...}". A word is not
always a parameter: a 64-bit integer or a double takes two. That is why the note counts words and says so.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

import iced_x86 as ix

from . import callees, cfg, glosses, operands
from .inventory import function_starting

_R, _K, _M = ix.Register, ix.OpKind, ix.Mnemonic
_ESP, _EBP = _R.RSP, _R.RBP  # as the widest register each is part of
IN_REGS = (_R.RAX, _R.RDX, _R.RCX)
_LOST_BY_CALL = frozenset(IN_REGS)
_INFO = ix.InstructionInfoFactory()
_CRT = re.compile(r"(?:msvc[rp]|ucrt|vcruntime|api-ms-win-crt|crtdll)")  # their functions leave the stack to the caller
BACK = 24  # instructions to look back from a call: each argument may take two
MOST = 6  # words listed when nobody says how many there are
PART = "in part computed"  # a byte or a half stored into a word: a local more often than an argument
MAX_BYTES = 0x4000
MAX_STEPS = 20_000
_LOW = "below"  # a place of the function's own frame, at a distance not known (`and esp, -16`, alloca)
_MAY = "may be above"  # the address of a parameter on one way here, and something else on another


@dataclass(frozen=True)
class Takes:
    words: int | None = None  # words of the stack it may read as arguments; None when that is not known
    regs: frozenset[int] = frozenset()  # of IN_REGS, those it is seen to read


def _full(r: int) -> int:
    return ix.RegisterExt.full_register(r)


def _signed(v: int) -> int:
    v &= 0xFFFFFFFF
    return v - (1 << 32) if v >> 31 else v


def _order(n: int) -> str:
    return f"{n}{ {1: 'st', 2: 'nd', 3: 'rd'}.get(n % 10 if n // 10 != 1 else 0, 'th') }"


# ---------------------------------------------------------------- the callee
def takes(b, target: int) -> Takes:
    """What the function starting at target takes. Takes() when it is not a function that can be followed."""
    done: dict[int, Takes] = b.__dict__.setdefault("_stackargs", {})
    if target not in done:
        done[target] = Takes()  # while it is being looked at: one that jumps to itself through others
        blocks = _blocks(b, target)
        if blocks:
            done[target] = Takes(_words(b, blocks), _registers(b, blocks))
    return done[target]


def _blocks(b, target: int) -> list | None:
    f = function_starting(b, target)
    if f is None or f.kind != "func" or f.lo != target or f.hi - f.lo > MAX_BYTES:
        return None
    blocks = [bl for bl in cfg.build(b, f.lo, f.hi, b.plt_names().get, None) if not bl.pad]
    return blocks if blocks and blocks[0].start == f.lo else None


def _pops(b, target: int) -> int | None:
    """Bytes of its caller's stack a function takes off when it returns (`ret 8`); None when that is not known."""
    done: dict[int, int | None] = b.__dict__.setdefault("_stackpops", {})
    if target not in done:
        rets = {b.machine(i.addr).immediate(0) if b.machine(i.addr).op_count else 0
                for bl in _blocks(b, target) or () for i in bl.insns if i.flow == "ret"}
        done[target] = rets.pop() if len(rets) == 1 else None
    return done[target]


def _plus(v, n: int):
    return v if v in (_LOW, _MAY) else v + n


def _above(v) -> bool:
    """Whether a register that holds this may point at the return address or the parameters over it."""
    return v == _MAY or v not in (None, _LOW) and v >= 0


def _joined(a: dict, b: dict) -> dict:
    """What holds on both of two ways to one place. A register that points at a parameter on one of them only is kept
    as such, since a read through it is a read of an argument that cannot be counted."""
    out = {}
    for r in a.keys() | b.keys():
        if a.get(r) == b.get(r):
            out[r] = a[r]
        elif r != _ESP and (_above(a.get(r)) or _above(b.get(r))):
            out[r] = _MAY
    return out


def _here(b, ins) -> bool:
    return ins.flow == "call" and ins.target == ins.end and b.reloc_in(ins) is None


def _moved(d, at: dict) -> dict | None:
    """Where the registers d writes point afterwards, as distances from esp on entry; None when it uses the
    address of a parameter in a way that is not followed."""
    sp, out = at.get(_ESP), {}
    if d.mnemonic == _M.LEA and d.memory_index != _R.NONE and _above(at.get(_full(d.memory_index))):
        return None
    if d.mnemonic == _M.LEAVE:
        if at.get(_EBP) == _MAY:
            return None
        return {_ESP: _plus(at[_EBP], 4)} if _EBP in at else {}
    if d.is_stack_instruction and sp is not None:
        out[_ESP] = _plus(sp, d.stack_pointer_increment)
    if not d.op_count or d.op0_kind != _K.REGISTER or ix.RegisterExt.size(d.op0_register) != 4:
        return out
    to = _full(d.op0_register)
    if d.mnemonic == _M.POP:
        if to == _ESP:
            out.pop(_ESP, None)
    elif d.mnemonic == _M.MOV and d.op1_kind == _K.REGISTER and _full(d.op1_register) in at:
        out[to] = at[_full(d.op1_register)]
    elif d.mnemonic == _M.LEA and _full(d.memory_base) in at:
        v = at[_full(d.memory_base)]
        if d.memory_index == _R.NONE:
            out[to] = _plus(v, _signed(d.memory_displacement))
        elif _above(_plus(v, _signed(d.memory_displacement))):
            return None
        else:
            out[to] = _LOW
    elif to in at and d.op1_kind not in (_K.REGISTER, _K.MEMORY) and d.mnemonic in (_M.ADD, _M.SUB):
        out[to] = _plus(at[to], _signed(d.immediate(1)) * (1 if d.mnemonic == _M.ADD else -1))
    elif to == _ESP and sp is not None and (sp == _LOW or sp <= 0) and d.mnemonic in (_M.AND, _M.SUB):
        out[to] = _LOW  # aligned, or room for an array whose size is computed
    return None if out.get(_ESP) == _MAY else out


def _words(b, blocks: list) -> int | None:
    """How many words above its return address the function may read; None when something hides it."""
    code = {bl.start: bl for bl in blocks}
    into: dict[int, dict] = {blocks[0].start: {_ESP: 0}}
    work, steps, most, given = [blocks[0].start], 0, 0, set()
    windows = b.format.startswith("PE") or b.format == "COFF"
    tables = b.jump_tables()
    framed = False  # ebp was made from esp somewhere
    while work:
        bl = code[work.pop()]
        at = dict(into[bl.start])
        for ins in bl.insns:
            steps += 1
            d = b.machine(ins.addr)
            if d is None or steps > MAX_STEPS or ins.flow == "invalid":
                return None
            if ins.pad:
                continue
            if ins.flow == "ret":
                if at.get(_ESP, 0) != 0:
                    return None  # it does not go back to the caller, or a call took off more than was thought
                given.add(d.immediate(0) if d.op_count else 0)
                continue
            info = _INFO.info(d)
            for m in info.used_memory():
                base = _full(m.base) if m.base != _R.NONE else _R.NONE
                if m.index != _R.NONE and _above(at.get(_full(m.index))) or at.get(base) == _MAY:
                    return None
                if m.segment in (_R.FS, _R.GS):
                    continue
                pushed = d.stack_pointer_increment < 0 and m.access in operands.WRITES
                popped = d.stack_pointer_increment > 0 and m.access in operands.READS and not m.displacement
                if base == _ESP and (pushed or popped and base not in at):
                    continue  # what a push or a call puts below the stack pointer, or a pop takes back
                if base not in at:
                    if base == _ESP or base == _EBP and framed:
                        return None  # how far it is from the arguments is not known here
                    continue
                if at[base] == _LOW:
                    continue
                size = ix.MemorySizeInfo(m.memory_size).size
                off = at[base] + _signed(m.displacement)
                if m.index != _R.NONE:
                    if off >= 0:
                        return None
                    continue
                last = off + max(size, 1) - 1
                if m.access in operands.WRITES and off < 4 and last >= 0:
                    return None  # it changes its return address
                if m.access in operands.READS and last >= 4:
                    most = max(most, (last - 4) // 4 + 1)
            new = _moved(d, at)
            if new is None or _escapes(d, at, new):
                return None
            inside = ins.target is not None and ins.target in code
            if ins.flow in ("call", "icall"):
                if _here(b, ins):  # `call $+5; pop ebx`: it only pushes where it is
                    if _ESP in at:
                        at[_ESP] = _plus(at[_ESP], -4)
                    continue
                if _in_register(b, ins, at):
                    return None
                pops = _call_pops(b, ins, windows)
                sp = at.get(_ESP)
                at = {r: v for r, v in at.items() if r not in _LOST_BY_CALL and r != _ESP}
                if sp == _LOW or sp is not None and pops is not None:
                    at[_ESP] = sp if sp == _LOW else sp + pops
                continue
            if ins.flow in ("jump", "cjump") and not inside or \
                    ins.flow == "ijump" and not (ins.addr in tables and code.keys() >= set(tables[ins.addr][1])):
                far = _handed_on(b, ins) if at.get(_ESP) == 0 else None
                if far is None or _in_register(b, ins, at):
                    return None
                most = max(most, far)
            for r in operands.written(d):
                at.pop(r, None)
            at.update(new)
            framed = framed or _EBP in new
        for t in bl.succs:
            if t not in code:
                continue
            old = into.get(t)
            both = at if old is None else _joined(old, at)
            if old is None or both != old:
                into[t] = dict(both)
                work.append(t)
    if len(given) > 1:
        return None
    n = given.pop() // 4 if given else 0
    if n and windows:
        return n if most <= n else None  # stdcall and its kin: the callee takes off exactly its arguments
    return max(n, most)  # on other systems `ret 4` takes off only the place of a returned struct


def _escapes(d, at: dict, new: dict) -> bool:
    """Whether d uses the address of a parameter for anything but reading or writing there, or moving it."""
    above = {r for r, v in at.items() if _above(v) and r != _ESP}
    if not above or new and d.mnemonic in (_M.MOV, _M.LEA, _M.ADD, _M.SUB):
        return False
    return any(d.op_kind(k) == _K.REGISTER and _full(d.op_register(k)) in above
               and not (k == 0 and d.op_count > 1 and d.mnemonic in (_M.MOV, _M.LEA, _M.MOVZX, _M.MOVSX) or d.mnemonic == _M.POP)
               for k in range(d.op_count))


def _in_register(b, ins, at: dict) -> bool:
    """Whether a call or a jump out may hand on the address of a parameter in a register. No import takes one there."""
    return any(_above(at.get(r)) for r in IN_REGS) and _import(b, ins) is None


def _call_pops(b, ins, windows: bool) -> int | None:
    """Bytes a call takes off its caller's stack. Off Windows only a function that returns a struct takes any;
    one of those behind an import or a pointer shows when the count does not come out at the return."""
    if not windows and ins.target is None:
        return 0
    if ins.flow == "call" and ins.target is not None and b.reloc_in(ins) is None and ins.target not in b.plt_names():
        n = _pops(b, ins.target)
        if n is not None:
            return n
    name = _import(b, ins) if windows else None
    return (0 if name and _CRT.match(b.import_dlls.get(name.split("@")[0], "")) else None) if windows else 0


def _handed_on(b, ins) -> int | None:
    """The words that what a jump out of the function goes to may read: this function's own arguments."""
    if b.reloc_in(ins):
        return None
    name = _import(b, ins)
    if name is not None:
        return _import_words(name)
    return takes(b, ins.target).words if ins.target is not None else None


def _registers(b, blocks: list) -> frozenset[int]:
    """Of eax, edx and ecx, those some path reads before it writes them, up to its first call."""
    from .argregs import _sets
    code = {bl.start: bl for bl in blocks}
    got: set[int] = set()
    seen: set[tuple[int, frozenset]] = set()
    work = [(blocks[0].start, frozenset(IN_REGS))]
    while work and len(seen) < MAX_STEPS:
        start, whole = work.pop()
        if (start, whole) in seen or not whole or start not in code:
            continue
        seen.add((start, whole))
        for ins in code[start].insns:
            d = b.machine(ins.addr)
            if ins.pad:
                continue
            if d is None or ins.flow in ("invalid", "ret") or ins.mnemonic in ("int", "syscall", "sysenter"):
                whole = frozenset()
                break
            # a push saves it or makes room, and the others read a register that may never have been set (argregs.py)
            if ins.mnemonic not in ("push", "pushal", "pushad", "xchg", "cpuid") and not _sets(d):
                reads = {_full(u.register) for u in _INFO.info(d).used_registers() if u.access in operands.READS}
                if ins.mnemonic.startswith("cmov") and _full(d.op0_register) not in {_full(d.memory_base), _full(d.memory_index)}:
                    reads.discard(_full(d.op0_register))
                got |= reads & whole
            whole -= operands.written(d)
            if ins.flow in ("call", "icall") and not _here(b, ins):
                thunk = b._pc_thunk_reg(ins.target) if ins.target is not None and b.reloc_in(ins) is None else None
                # __x86.get_pc_thunk.ax changes the register it is named for, and nothing else
                whole = whole - {_full(thunk)} if thunk else frozenset()
        work += [(t, whole) for t in code[start].succs]
    return frozenset(got)


# ---------------------------------------------------------------- the call
def _import(b, ins) -> str | None:
    if ins.target is not None and ins.target in b.plt_names():
        return b.plt_names()[ins.target]
    c = callees.at(b, ins.addr) if ins.target is None else None
    return c.name if c is not None else None


def _import_words(name: str) -> int | None:
    from .argregs import OPENS, _arity, _bare
    n = _arity(name)
    # open reads a mode only when it creates the file: two words are always arguments, a third may be anything
    return None if n is None else n[0] if _bare(name) in OPENS else n[1]


def at_call(b, ins) -> Takes:
    if b.reloc_in(ins):  # an object file: the linker fills in where it goes
        return Takes()
    name = _import(b, ins)
    if name is not None:
        return Takes(_import_words(name))
    return takes(b, ins.target) if ins.target is not None else Takes()


def call_args(b, insns: list, k: int) -> str | None:
    """The note for the call at insns[k], from the code just above it, back to the last call or jump or the last
    place a jump lands. Only what is written there is named: a word or a register not listed was set earlier.

    A store through another register than esp is taken not to reach the words being passed: compilers write
    them through esp. One through esp and an index ends the look back."""
    if insns[k].flow not in ("call", "icall"):
        return None
    want = at_call(b, insns[k])
    if want.words == 0 and not want.regs:
        return None
    words, regs = _set_above(b, insns, k, want.regs)
    parts = [regs[r] for r in IN_REGS if r in regs]
    said = ["args in registers: " + ", ".join(parts)] if parts else []
    if want.words is not None:
        listed = [f"{_order(n + 1)} {words[n]}" for n in sorted(words) if n < want.words]
        if listed:
            said.append(("and" if said else "args") + " by 4-byte stack word: " + ", ".join(listed))
    else:
        run = 0
        while run in words and run < MOST and not words[run].startswith(PART):
            run += 1
        if run:
            said.append("4-byte words on the stack at the call, any stack arguments first: "
                        + ", ".join(f"{_order(n + 1)} {words[n]}" for n in range(run)))
    return "{" + "; ".join(said) + "}" if said else None


def _set_above(b, insns: list, k: int, regs) -> tuple[dict[int, str], dict[int, str]]:
    """(word number from esp at the call -> "= value" or "computed at", register -> "ecx = value")."""
    lands = b.landings()
    words: dict[int, str] = {}
    named: dict[int, str] = {}
    cur: int | None = 0  # esp after insns[j], from esp at the call
    for j in range(k - 1, max(-1, k - 1 - BACK), -1):
        if insns[j + 1].addr in lands or insns[j].flow != "other":
            break
        ins = insns[j]
        d = b.machine(ins.addr)
        if d is None:
            break
        wrote = operands.written(d)
        for r in regs:
            if r in wrote and r not in named:
                name = {_R.RAX: "eax", _R.RDX: "edx", _R.RCX: "ecx"}[r]
                named[r] = glosses._value(b, insns, j, k, d, r, (name,))
        if cur is None:
            continue
        before = _before(d, cur) if _ESP in wrote else cur
        if before is None:
            cur = None  # how far esp moved is not known: the registers may still be followed
            continue
        for m in _INFO.info(d).used_memory():
            if m.access not in operands.WRITES or _full(m.base) != _ESP or m.segment in (_R.FS, _R.GS):
                continue
            if m.index != _R.NONE:
                before = None
                break
            pushes = d.stack_pointer_increment < 0
            off = cur if pushes else before + _signed(m.displacement)
            size = ix.MemorySizeInfo(m.memory_size).size
            whole = size == 4 and off % 4 == 0
            text = _what(b, insns, j, k, d, 0 if pushes else 1) if whole else \
                f"{'computed' if size >= 4 and off % 4 == 0 else PART} at {ins.addr:#x}"
            for n in range(off // 4, (off + max(size, 1) - 1) // 4 + 1):
                if n >= 0:
                    words.setdefault(n, text)
        cur = before
    return words, named


def _before(d, cur: int) -> int | None:
    """esp before an instruction that changes it, from what it is after; None when that is not known."""
    if d.mnemonic in (_M.PUSH, _M.POP, _M.PUSHFD, _M.POPFD) and not (
            d.mnemonic == _M.POP and d.op0_kind == _K.REGISTER and _full(d.op0_register) == _ESP):
        return cur - d.stack_pointer_increment
    if d.op_count == 2 and d.op0_kind == _K.REGISTER and d.op0_register == _R.ESP:
        if d.mnemonic in (_M.ADD, _M.SUB) and d.op1_kind not in (_K.REGISTER, _K.MEMORY):
            return cur - _signed(d.immediate(1)) * (1 if d.mnemonic == _M.ADD else -1)
        if d.mnemonic == _M.LEA and d.memory_base == _R.ESP and d.memory_index == _R.NONE:
            return cur - _signed(d.memory_displacement)
    return None


def _what(b, insns: list, j: int, k: int, d, op: int) -> str:
    """What insns[j] stores, its operand number op, as it stands at insns[k]."""
    ins = insns[j]
    here = f"computed at {ins.addr:#x}"
    if d.mnemonic not in (_M.PUSH, _M.MOV) or d.op_count <= op or b.reloc_in(ins):
        return here
    kind = d.op_kind(op)
    if kind == _K.MEMORY:
        regs, memory = operands.changed(b, insns, j, k)
        moved = _full(d.memory_base) == _ESP or _full(d.memory_index) == _ESP  # by the push itself
        old = f" as it was at {ins.addr:#x}" if regs or memory or moved else ""
        return f"= value at {ins.text.split(' ', 1)[1].split(' ptr ')[-1]}{old}"
    if kind != _K.REGISTER:
        return f"= {ins.text.split(' ', 1)[1].rsplit(', ', 1)[-1].split(' ptr ')[-1]}"
    reg = d.op_register(op)
    if reg in (_R.CS, _R.DS, _R.ES, _R.FS, _R.GS, _R.SS):
        return here
    name, wide = operands.name(reg), _full(reg)
    if wide == _ESP:
        return f"= address of stack esp as it was at {ins.addr:#x}"
    for i in range(j - 1, max(-1, k - 1 - BACK), -1):  # what was put into the register just before
        x = b.machine(insns[i].addr)
        if insns[i + 1].addr in b.landings() or insns[i].flow != "other" or x is None:
            break
        if wide in operands.written(x):
            if x.mnemonic == _M.LEA and x.op0_register == reg and insns[i].refs and x.memory_index == _R.NONE and not b.reloc_in(insns[i]):
                return f"= address {insns[i].refs[0]:#x}"  # from the GOT's address, kept in a register
            said = glosses._value(b, insns, i, k, x, wide, (name,))
            return said.removeprefix(name + " ") if " = " in said else f"= {said}"
    later = any(wide in operands.written(b.machine(i.addr)) for i in insns[j + 1:k])
    return f"= {name}" + (f" as it was at {ins.addr:#x}" if later else "")
