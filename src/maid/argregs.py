"""Which argument registers a function reads: the ones some path uses before writing them.

A call line lists what each argument register holds. Which registers are arguments is a fact about the
callee, not the caller: a register the caller used as scratch (rcx, most often) reads as a fourth argument,
and three graded-false claims of one run passed "the first argument (rdi)" to a function that takes none.
This module answers from the callee's code, by liveness over its blocks from the decoder's register data,
with two answers that err in opposite directions:

- `taken`: the positions the function may read. What it leaves out the function cannot read, so a value put
  there is not an argument. Whatever cannot be followed (a pointer call, a system call, a function with any
  number of arguments) counts as reading every register.
- `seen`: the positions the function is seen to read. What cannot be followed adds nothing.

Where the two agree the set is known (`exact`), and only then is it stated ("reads only rdi, rsi").

What a call leaves in the registers matters as much as what it reads. An import may change every argument
register. A function of the program changes those its own code and its callees write, and a compiler that
sees it keeps values in the others across the call (gcc's -fipa-ra), so a read after such a call can still
be of the caller's argument. One that is written on some paths only errs both ways: for `taken` it is
overwritten when every path to the return writes it, for `seen` when any may.

Functions that call each other are solved together, from nothing read upwards until nothing changes, so the
answer does not depend on which function is asked about first.
"""

from __future__ import annotations

import dataclasses
import re
from dataclasses import dataclass, field

import iced_x86 as ix

from . import callees, cfg, glosses
from .inventory import function_starting
from .morefacts import import_arity

_R = ix.Register
SYSV = (_R.RDI, _R.RSI, _R.RDX, _R.RCX, _R.R8, _R.R9)
WIN64 = (_R.RCX, _R.RDX, _R.R8, _R.R9)
_READS = {ix.OpAccess.READ, ix.OpAccess.READ_WRITE, ix.OpAccess.COND_READ, ix.OpAccess.READ_COND_WRITE}
_WRITES = {ix.OpAccess.WRITE, ix.OpAccess.READ_WRITE}
_ANY_WRITE = _WRITES | {ix.OpAccess.COND_WRITE, ix.OpAccess.READ_COND_WRITE}
_INFO = ix.InstructionInfoFactory()
_KERNEL = {"syscall", "sysenter", "int"}  # reads the registers the system call number asks for
OPENS = {"open": 1, "open64": 1, "openat": 2, "openat64": 2}  # position of the flags: a mode follows if they create a file
MAX_BYTES = 0x4000  # of one function: a longer one is not followed
MAX_FUNCS = 20_000  # functions solved for one question


MAY, SEEN, KEPT = range(3)  # may be read; is seen to be read; may still hold what it held on entry at a return


@dataclass
class _Step:
    """What a stretch of code does to the set of registers live after it, as bits: kills, then uses. One of each
    for each question (MAY, SEEN, KEPT), and the function called at its end, whose own sets are added when known."""
    kill: list[int]
    use: list[int]
    callee: int | None = None
    returns: bool = True  # the callee comes back here, with the registers it writes changed: a call, not a jump


@dataclass
class _Func:
    blocks: list[tuple[int, list[_Step], list[int]]] = field(default_factory=list)  # (start, steps last first, successors)
    preds: dict[int, list[int]] = field(default_factory=dict)
    writes: int = 0  # argument registers its own code may change
    calls: set[int] = field(default_factory=set)  # functions of the program it calls or jumps to
    variadic: bool = False


@dataclass
class _Solved:
    may: dict[int, int | None] = field(default_factory=dict)
    seen: dict[int, int | None] = field(default_factory=dict)
    clobbers: dict[int, int] = field(default_factory=dict)
    kept: dict[int, int] = field(default_factory=dict)


def order(b) -> tuple[int, ...]:
    return WIN64 if b.format in ("PE32+", "COFF") else SYSV


def _bits(n: int, regs: tuple) -> int:
    return (1 << min(n, len(regs))) - 1


def _positions(mask: int | None) -> frozenset[int] | None:
    return None if mask is None else frozenset(k for k in range(6) if mask >> k & 1)


def taken(b, target: int) -> frozenset[int] | None:
    """Argument positions (0 for the first) the function starting at target may read; None when target is not
    the start of a function this module follows (32-bit code, a function too long)."""
    return _positions(_solve(b, target).may.get(target))


def seen(b, target: int) -> frozenset[int] | None:
    """The positions the function is seen to read: a subset of `taken`."""
    return _positions(_solve(b, target).seen.get(target))


def exact(b, target: int) -> frozenset[int] | None:
    """The positions the function reads, when that is known."""
    may = taken(b, target)
    return may if may is not None and may == seen(b, target) else None


def at_call(b, ins) -> frozenset[int] | None:
    """The positions that can be arguments of the call at ins: what a function of the program may read, or as
    many as an import's signature has. None when that is not known, and every register set then counts."""
    if b.bitness != 64 or b.reloc_in(ins):  # in an object file the target is filled in by the linker
        return None
    name = _import(b, ins)
    if name is not None:
        n = _arity(name)
        return None if n is None else frozenset(range(max(n)))
    return taken(b, ins.target) if ins.flow == "call" and ins.target is not None else None


def _import(b, ins) -> str | None:
    """The import a call or a jump reaches, through its stub or its slot."""
    if ins.target is not None:
        return b.plt_names().get(ins.target)
    c = callees.at(b, ins.addr)
    return c.name if c is not None else None


def _bare(name: str) -> str:
    return name.split("@")[0]


def _arity(name: str, insns: list | None = None, k: int = 0) -> tuple[int, int] | None:
    """(fewest, most) arguments a call to an import reads, or None for any number. open and openat read a mode
    when the flags create a file; insns and k, when given, are the code before the call, which may set them."""
    at = OPENS.get(_bare(name))
    if at is None:
        n = import_arity(name)
        return None if n is None else (n, n)
    if insns is not None:
        code = [*insns[:k], dataclasses.replace(insns[k], flow="call")]
        m = re.search(rf"{at + 1}(?:st|nd|rd|th) \w+ = (0x[0-9a-f]+|\d+)(?=,|\}})", glosses.call_args(code, k) or "")
        if m:
            v = int(m[1], 0)
            n = at + (2 if v & 0x40 or v & 0x410000 == 0x410000 else 1)  # O_CREAT, O_TMPFILE
            return n, n
    return at + 1, at + 2


# ---------------------------------------------------------------- one function
def _sets(d) -> bool:
    """`or r, -1`, `and r, 0` and `sbb r, r` do not depend on what r held. The decoder knows `xor r, r`."""
    if d.op_count != 2 or d.op0_kind != ix.OpKind.REGISTER:
        return False
    if d.mnemonic == ix.Mnemonic.SBB:
        return d.op1_kind == ix.OpKind.REGISTER and d.op1_register == d.op0_register
    want = {ix.Mnemonic.OR: -1, ix.Mnemonic.AND: 0}.get(d.mnemonic)
    if want is None or d.op1_kind == ix.OpKind.REGISTER or d.op1_kind == ix.OpKind.MEMORY:
        return False
    full = (1 << 8 * ix.RegisterExt.size(d.op0_register)) - 1
    return d.immediate(1) & full == want & full


def _effect(b, ins, regs: tuple) -> tuple[_Step, int]:
    """(step, registers written at all) of an instruction that is not a call or a jump."""
    every = _bits(6, regs)
    if ins.pad:
        return _Step([0, 0, 0], [0, 0, 0]), 0
    d = ix.Decoder(b.bitness, b.read(ins.addr, ins.length), ip=ins.addr).decode()
    if d.is_invalid:
        return _Step([0, 0, 0], [every, 0, every]), every
    reads = whole = part = 0
    for u in _INFO.info(d).used_registers():
        full = ix.RegisterExt.full_register(u.register)
        if full not in regs:
            continue
        bit = 1 << regs.index(full)
        if u.access in _READS:
            reads |= bit
        if u.access in _WRITES and ix.RegisterExt.size(u.register) >= 4:  # a 4-byte write clears the upper half
            whole |= bit
        if u.access in _ANY_WRITE:
            part |= bit
    if ins.mnemonic == "cpuid" or _sets(d):  # cpuid's ecx is a sub-leaf, often left unset
        reads = 0
    if ins.mnemonic in _KERNEL:
        return _Step([whole, part, whole], [every, 0, 0]), part
    # `sete dl` leaves the rest of rdx the caller's, so it ends the register's life for one answer only: what is
    # read after it is not seen to be the argument. A push may save a register, align the stack or pass a
    # seventh argument, and `xchg rsi, rbx` around cpuid saves rbx: neither is seen to read an argument.
    return _Step([whole, part, whole], [reads, 0 if ins.mnemonic in ("push", "xchg") else reads, 0]), part


def _join(steps: list[_Step], s: _Step) -> None:
    """Adds the step of earlier code to steps (last first), merged into the last one when neither calls."""
    if steps and s.callee is None and steps[-1].callee is None:
        last = steps[-1]
        for a in (MAY, SEEN, KEPT):
            last.use[a] = last.use[a] & ~s.kill[a] | s.use[a]
            last.kill[a] |= s.kill[a]
    else:
        steps.append(s)


def _read(b, f, regs: tuple) -> _Func | None:
    """The blocks of f as steps; None when it cannot be followed."""
    if f.hi - f.lo > MAX_BYTES:
        return None
    blocks = [bl for bl in cfg.build(b, f.lo, f.hi, b.plt_names().get, None) if not bl.pad]
    if not blocks or blocks[0].start != f.lo:
        return None
    every = _bits(6, regs)
    out = _Func()
    starts = {bl.start for bl in blocks}
    tables = b.jump_tables()
    rax_set = False
    for bl in blocks:
        steps: list[_Step] = []
        last = bl.insns[-1]
        if not bl.succs and last.flow not in ("ret", "jump", "ijump") and last.mnemonic not in ("ud2", "hlt", "int3") \
                and not (last.flow in ("call", "icall") and cfg._noreturn_call(last, b.plt_names().get, b)):
            steps.append(_Step([0, 0, 0], [every, 0, every]))  # runs on into code that is not this function's
        for k in range(len(bl.insns) - 1, -1, -1):
            ins = bl.insns[k]
            if ins.flow in ("call", "icall", "jump", "cjump", "ijump", "ret", "invalid"):
                s, wrote = _transfer(b, f, bl.insns, k, regs, starts, tables)
                if s is not None:
                    out.writes |= wrote
                    if s.callee is not None:
                        out.calls.add(s.callee)
                    _join(steps, s)
                if ins.flow not in ("icall", "ijump"):
                    continue
                s, wrote = _effect(b, ins, regs)  # `call [rdi+8]` reads rdi itself
            else:
                s, wrote = _effect(b, ins, regs)
            out.writes |= wrote
            _join(steps, s)
        out.blocks.append((bl.start, steps, [t for t in bl.succs if t in starts]))
        for t in bl.succs:
            out.preds.setdefault(t, []).append(bl.start)
    # a function with any number of arguments saves every register that may hold one, after a look at al: the
    # number of vector registers used, which only its caller sets
    for ins in blocks[0].insns:
        if ins.text == "test al, al" and not rax_set and ins.addr < f.lo + 64:
            out.variadic = True
        rax_set |= bool(re.match(r"\w+ (?:[er]?ax|al)\b", ins.text)) and ins.mnemonic not in ("test", "cmp", "push")
    return out


def _transfer(b, f, insns: list, k: int, regs: tuple, starts: set[int], tables) -> tuple[_Step | None, int]:
    """The step of a call, a jump or a return, and the registers it may change; None for a jump inside f."""
    ins = insns[k]
    every = _bits(6, regs)
    if ins.flow == "ret":
        return _Step([every] * 3, [0, 0, every]), 0
    if ins.flow == "invalid":
        return _Step([0, 0, 0], [every, 0, every]), every
    if ins.flow in ("jump", "cjump") and ins.target is not None and f.lo <= ins.target < f.hi:
        return (None, 0) if ins.target in starts else (_Step([0, 0, 0], [every, 0, every]), every)
    if ins.flow == "ijump" and ins.addr in tables:
        return None, 0
    # what is live after it and not through it: nothing after a jump out, everything after a conditional one
    out = [every] * 3 if ins.flow in ("jump", "ijump") else [0, 0, 0]
    name = None if b.reloc_in(ins) else _import(b, ins)
    if name is not None:
        n = _arity(name, insns, k)
        return _Step(out if ins.flow == "cjump" else [every] * 3,
                     [every, 0, 0] if n is None else [_bits(n[1], regs), _bits(n[0], regs), 0]), every
    g = function_starting(b, ins.target) if ins.target is not None and not b.reloc_in(ins) else None
    if g is not None and g.kind == "func":  # what it reads and changes is added when solved
        return _Step(out, [0, 0, 0], g.lo, ins.flow == "call"), 0
    # code not known here: a call changes every argument register by convention, a jump may go on to anything
    return _Step([out[MAY], every, every], [every, 0, 0 if ins.flow in ("call", "icall") else every]), every


# ---------------------------------------------------------------- functions that call each other
def _live(fn: _Func, a: int, of: dict[int, int], lost: dict[int, int], every: int = 0) -> int:
    """The registers live at fn's entry, for question a. of: the answers for the functions it calls; lost: the
    registers each of them may change, or for MAY and KEPT the ones it may leave alone, taken from every."""
    at = {start: 0 for start, _, _ in fn.blocks}
    code = {start: (steps, succs) for start, steps, succs in fn.blocks}
    work = [start for start, _, _ in fn.blocks]
    while work:
        start = work.pop()
        steps, succs = code[start]
        live = 0
        for t in succs:
            live |= at[t]
        for s in steps:
            use = s.use[a]
            kill = s.kill[a]
            if s.callee is not None:
                if a != KEPT or not s.returns:
                    use |= of[s.callee]
                if s.returns:
                    kill |= lost[s.callee] if a == SEEN else every & ~lost[s.callee]
            live = live & ~kill | use
        if live != at[start]:
            at[start] = live
            work += [p for p in fn.preds.get(start, ()) if p not in work]
    return at[fn.blocks[0][0]]


def _solve(b, target: int) -> _Solved:
    """The answers for the function at target and every function it reaches, kept on the binary."""
    done: _Solved = b.__dict__.setdefault("_argregs", _Solved())
    if b.bitness != 64 or target in done.may:
        return done
    regs = order(b)
    every = _bits(6, regs)
    # what target reaches, callees first where there is a first
    funcs: dict[int, _Func | None] = {}
    after: list[int] = []
    work: list[tuple[int, bool]] = [(target, False)]
    while work:
        lo, back = work.pop()
        if back:
            after.append(lo)
            continue
        if lo in funcs or lo in done.may:
            continue
        f = function_starting(b, lo)
        funcs[lo] = _read(b, f, regs) if f is not None and f.kind == "func" and f.lo == lo and len(funcs) < MAX_FUNCS else None
        work.append((lo, True))
        if funcs[lo] is not None:
            work += [(c, False) for c in sorted(funcs[lo].calls, reverse=True)]
    callers: dict[int, list[int]] = {}
    for lo, fn in funcs.items():
        for c in fn.calls if fn is not None else ():
            callers.setdefault(c, []).append(lo)

    def settle(known: dict[int, int], start: dict[int, int], value) -> dict[int, int]:
        """The least values that agree with each other; known: those of functions solved before."""
        got = {**known, **start}
        todo = list(reversed(after))
        while todo:
            lo = todo.pop()
            if funcs[lo] is None:
                continue
            v = value(funcs[lo], got)
            if v != got[lo]:
                got[lo] = v
                todo += [c for c in callers.get(lo, ()) if c not in todo]
        return got

    def written(fn: _Func, got: dict[int, int]) -> int:
        mask = fn.writes
        for c in fn.calls:
            mask |= got[c]
        return mask
    clobbers = settle(done.clobbers, {lo: every if fn is None else 0 for lo, fn in funcs.items()}, written)
    # one not followed may read everything, so what is live after a call of it does not matter
    kept = settle(done.kept, {lo: every if fn is None else 0 for lo, fn in funcs.items()},
                  lambda fn, got: _live(fn, KEPT, got, got, every))
    old = [{lo: v if v is not None else unknown for lo, v in part.items()}
           for part, unknown in ((done.may, every), (done.seen, 0))]
    may = settle(old[0], {lo: every if fn is None else 0 for lo, fn in funcs.items()},
                 lambda fn, got: _live(fn, MAY, got, kept, every))
    sure = settle(old[1], dict.fromkeys(funcs, 0),
                  lambda fn, got: 0 if fn.variadic else _live(fn, SEEN, got, clobbers))
    for lo, fn in funcs.items():
        done.clobbers[lo], done.kept[lo] = clobbers[lo], kept[lo]
        done.seen[lo] = None if fn is None else sure[lo]
    for lo, fn in funcs.items():  # last: another thread takes a function in here as solved
        done.may[lo] = None if fn is None else may[lo]
    return done
