"""A contract for every function, computed from its code: what it takes, what it gives back, what it changes.

maid's summaries said what a function is for and left out what a caller must know: two arguments, the
second compared with 5; 0 when the file cannot be opened; `verbose` set to 1. Rebuilding a program from
such a report failed on exactly those (rebuild bench, 2026-12-24). A model asked for them guesses.
They can be computed, so here code writes them and no model is involved.

One record per function, `func.contract`, one fact a line with the address it was read at:

    0x2740: takes 2 arguments: arg1 (rdi), arg2 (esi)
    0x2751: arg1 is a pointer: reads dword +0x10; writes qword +0x18
    0x2788: returns 0, only when arg2 != 5
    0x2770: sets data_4068 = 1, only when arg2 == 5
    0x2780: call fprintf(stderr, "bad %d\\n", arg2), only when arg2 != 5

"only when" lists branch conditions every way to that line has passed: necessary, and said to be no more.
What this module cannot tell is left out or named ("not followed"), and a contract says which of its three
parts (inputs, outputs, effects) nothing was left out of; status counts are made from that (spec.py).

It runs after the analysis (spec.py): nothing here is put in a model's prompt.
"""

from __future__ import annotations

import re
import time
from dataclasses import dataclass, field

import iced_x86 as ix

from . import bottomup, cfg, effects, libsigs, values
from . import symex as sx
from .dataflow import KERNEL, Body, Exec, Flow, Site, body, demand, hidden_write, lowest, stack_base
from .inventory import function_at, function_starting, inventory
from .symex import S, X
from .words import SIZE, Words

VERSION = "1"
MAX_LINES = 160  # of one record
MAX_CALLERS = 60
MAX_FUNCS = 4000  # some 0.4 MB of memory each


@dataclass
class Mem:
    at: int
    addr: X
    size: int
    write: bool
    value: X | None
    block: int


@dataclass
class Facts:
    """What one function's code does, before it is put in words."""
    body: Body
    flow: Flow
    owner: dict[int, int]  # instruction -> its block
    mem: list[Mem] = field(default_factory=list)
    calls: list[tuple[Site, int]] = field(default_factory=list)
    tests: list[tuple[int, X, int]] = field(default_factory=list)  # (branch, condition, block)
    rets: list[tuple[int, X, int]] = field(default_factory=list)  # (instruction, rax, block)
    used: set[str] = field(default_factory=set)  # argument registers its own code reads
    passes: list[tuple[Site, dict[int, set[str]]]] = field(default_factory=list)  # argument position -> registers it may carry
    xmm: set[int] = field(default_factory=set)  # floating-point argument registers read
    stacked: int = 0  # arguments its own code reads from the stack, past those in registers
    variadic: int | None = None  # named arguments of a function that takes any number (-1: not known)
    sets_xmm0: bool = False
    leaves: dict[int, int] = field(default_factory=dict)  # block -> function a conditional jump leaves to
    kernel: list[int] = field(default_factory=list)  # system calls made without a library function
    hidden: bool = False  # an instruction reads or writes memory at an address this view cannot name


@dataclass
class Fact:
    """One thing a function does, with the branch conditions passed on every way to it."""
    at: int
    kind: str  # call, write, return, or local (a write into a buffer in its own frame)
    text: str
    conds: list
    block: int
    site: Site | None = None
    addr: X | None = None  # for a write: where
    value: X | None = None  # what is written or returned
    step: tuple | None = None  # for a write that changes what is there: (add, sub, inc, dec, or, and, xor; by what)


@dataclass
class Contract:
    lo: int
    hi: int
    name: str
    lines: list[str] = field(default_factory=list)
    nargs: int | None = None
    known: dict[str, bool] = field(default_factory=dict)
    inputs: list[str] = field(default_factory=list)
    outputs: list[str] = field(default_factory=list)
    effects: list[str] = field(default_factory=list)
    names: list[str] = field(default_factory=list)  # what v1, v2, ... in the other lines are
    facts: list[Fact] = field(default_factory=list)
    words: Words | None = None
    reaches: dict[str, list[str]] = field(default_factory=dict)
    never_returns: bool = False
    part_of: int | None = None  # the function a compiler split this off: read with that one, and counted there

    @property
    def full(self) -> bool:
        return all(self.known.get(k) for k in ("inputs", "outputs", "effects"))

    def as_dict(self) -> dict:
        return {"lo": self.lo, "hi": self.hi, "name": self.name, "nargs": self.nargs, "known": self.known,
                "inputs": self.inputs, "outputs": self.outputs, "effects": self.effects, "names": self.names, "reaches": self.reaches,
                "never_returns": self.never_returns, "part_of": self.part_of, "full": self.full}


def _stub(b, f) -> bool:
    sec = b.section_for(f.lo)
    return sec is None or b.is_stub_section(sec)


class Program:
    """Facts that need more than one function."""

    def __init__(self, b, deadline: float | None = None, last: set[int] | frozenset = frozenset()):
        self.b = b
        self.deadline = deadline
        self.win = sx.win64(b)
        self.regs = values.WIN_ARGREGS if self.win else values.ARGREGS
        self.funcs = [f for f in inventory(b) if f.kind == "func" and not _stub(b, f)]
        main = bottomup.main_of(b)
        self.order = sorted(self.funcs, key=lambda f: (f.lo in last, f.lo != main, f.hi - f.lo))
        self.last = last
        self.plt = dict(b.plt_names())
        self.pie = min((s.addr for s in b.sections if s.addr), default=0) < 0x10000
        self.facts: dict[int, Facts | None] = {}
        self.within: dict[int, int] = {}  # start of a split-off part -> the function it belongs to
        self.skipped: dict[int, str] = {}
        self.noreturn = self._noreturn()
        self.nargs: dict[int, int | None] = {}
        self._insns: dict[int, list] = {}
        self._users: dict[int, tuple[int, int, int]] = {}
        self._reach: dict[int, dict[str, set[str]]] = {}

    # ---------------------------------------------------------------- names
    def name(self, a: int) -> str | None:
        return self.b.name_of(a)

    def import_at(self, a: int | None) -> str | None:
        return self.plt.get(a) if a is not None else None

    def own(self, a: int | None):
        """The program's function that starts at a, or None (an import stub, or no function)."""
        g = function_starting(self.b, a) if a is not None else None
        return g if g is not None and not _stub(self.b, g) and a not in self.plt else None

    # ---------------------------------------------------------------- functions that never come back
    def _noreturn(self) -> set[int]:
        out = {a for a, n in self.plt.items() if n.split("@")[0].lstrip("_") in ("longjmp", "siglongjmp", "longjmp_chk")}
        b = self.b
        code = {}
        for insns in b.sweep().values():
            for i in insns:
                code[i.addr] = i

        def comes_back(f) -> bool:
            seen, todo = set(), [f.lo]
            while todo:
                a = todo.pop()
                if a in seen:
                    continue
                seen.add(a)
                ins = code.get(a)
                if ins is None or ins.flow in ("ret", "ijump", "invalid") or len(seen) > 20000:
                    return True
                if ins.mnemonic in ("hlt", "ud2"):
                    continue
                if ins.flow in ("call", "icall") and (ins.target in out or cfg._noreturn_call(ins, self.name, b)):
                    continue
                if ins.flow in ("jump", "cjump"):
                    t = ins.target
                    if t is None:
                        return True
                    if f.lo <= t < f.hi:
                        todo.append(t)
                    else:
                        n = self.import_at(t)
                        gone = t in out or n is not None and n.split("@")[0].lstrip("_") in sx._NORET
                        g = function_at(b, t)
                        if not gone and g is not None and g.lo != f.lo and not self._called(g):
                            todo.append(t)  # a split-off part: read on there
                        elif not gone:
                            return True
                    if ins.flow == "jump":
                        continue
                todo.append(ins.end)
            return False

        for _ in range(8):
            new = {f.lo for f in self.funcs if f.lo not in out and not comes_back(f)}
            if not new:
                break
            out |= new
        return out

    def _called(self, g) -> bool:
        """Is g entered as a function (a call, its address taken, an export), or only jumped into?"""
        if g.lo == self.b.entry:
            return True
        for x in self.b.xref_index().get(g.lo, []):
            if x.flow not in ("jump", "cjump"):
                return True
        return bool(self.b.pointer_slots(g.lo, 1))

    def parts(self, f) -> list[tuple[int, int]]:
        """Address ranges the compiler split off f (foo.cold): entered only by jumps from f and its parts."""
        got = [f]
        xr = self.b.xref_index()
        for g in got:
            for ins in self.b.decode(g.lo, g.hi):
                t = ins.target if ins.flow in ("jump", "cjump") else None
                if t is None or any(p.lo <= t < p.hi for p in got):
                    continue
                h = function_at(self.b, t)
                if h is None or _stub(self.b, h) or h.lo in self.plt or self._called(h) or h.hi - h.lo > 0x4000:
                    continue
                inside = [(x.addr, x) for a in range(h.lo, h.hi) for x in xr.get(a, []) if x.flow in ("jump", "cjump")
                          and not h.lo <= x.addr < h.hi]
                back = any(i.flow in ("jump", "cjump") and i.target is not None and any(p.lo < i.target < p.hi for p in got)
                           for i in self.b.decode(h.lo, h.hi))
                if all(any(p.lo <= a < p.hi for p in got) for a, _ in inside) and \
                        (back or t != h.lo or any(x.flow == "cjump" for _, x in inside)):
                    got.append(h)
        return [(p.lo, p.hi) for p in got[1:]]

    # ---------------------------------------------------------------- one function's facts
    def look(self, f) -> Facts | None:
        if f.lo in self.facts:
            return self.facts[f.lo]
        out = None
        try:
            if self.b.bitness != 64:
                self.skipped[f.lo] = "32-bit code"
            elif self.b.go_library:
                self.skipped[f.lo] = "Go passes arguments in other registers"
            elif f.lo in self.last and f.lo not in self.called:
                self.skipped[f.lo] = "library code"
            elif self.deadline is not None and time.monotonic() > self.deadline:
                self.skipped[f.lo] = "out of time"
            elif len(self.facts) - len(self.skipped) >= MAX_FUNCS:
                self.skipped[f.lo] = f"more than {MAX_FUNCS} functions"
            else:
                parts = self.parts(f)
                bd = body(self.b, f, self.name, self.noreturn, parts)
                if bd is None:
                    self.skipped[f.lo] = "too large or not decodable"
                else:
                    out = gather(self, Flow(self.b, bd))
                    self.within.update({lo: f.lo for lo, _ in parts})
        except (RuntimeError, RecursionError, ValueError, IndexError, KeyError) as e:
            self.skipped[f.lo] = f"{type(e).__name__}: {e}"[:120]
        self.facts[f.lo] = out
        return out

    def run(self) -> None:
        """Facts of every function, then how many arguments each takes: a register a function passes on
        untouched counts when the function it calls reads it."""
        self.called: set[int] = set()  # what the functions looked at first call: their argument counts are needed
        for f in self.order:
            x = self.look(f)
            if x is not None and self.last and f.lo not in self.last:
                self.called.update(s.target for s, _ in x.calls if s.target is not None)
        n = {}
        for f in self.funcs:
            x = self.facts[f.lo]
            if x is None:
                self.nargs[f.lo] = None
                continue
            n[f.lo] = max((self.regs.index(r) + 1 for r in x.used if r in self.regs), default=0)
            if x.stacked and x.variadic is None:  # the stack is used only once the registers are full
                n[f.lo] = len(self.regs) + x.stacked
            if x.variadic is not None and x.variadic >= 0:
                n[f.lo] = x.variadic
        self.unsure: dict[int, bool] = {lo: bool(self.facts[lo].kernel) for lo in n}
        ch = True
        while ch:
            ch = False
            for lo in n:
                x = self.facts[lo]
                if x.variadic is not None:
                    continue
                for site, carry in x.passes:
                    k, sure = self.takes(site, n)
                    if k is None or not sure:
                        if any(j >= (k or 0) for j in carry) and not self.unsure[lo]:
                            self.unsure[lo] = ch = True
                    top = max((self.regs.index(r) + 1 for j, rs in carry.items() if k is not None and j < k
                               for r in rs), default=0)
                    if top > n[lo]:
                        n[lo], ch = top, True
                    g = self.own(site.target)
                    if g is not None and self.unsure.get(g.lo) and any(j >= n.get(g.lo, 0) for j in carry) and not self.unsure[lo]:
                        self.unsure[lo] = ch = True
        self.nargs.update(n)

    def takes(self, site: Site, n: dict | None = None) -> tuple[int | None, bool]:
        """(how many arguments the function called takes, whether nothing more can be passed)."""
        n = self.nargs if n is None else n
        g = self.own(site.target)
        if g is not None:
            x = self.facts.get(g.lo)
            return n.get(g.lo), x is not None and x.variadic is None and n.get(g.lo) is not None
        if site.name is None or site.target is not None and site.target not in self.plt:
            return None, False
        return libsigs.takes(site.name, lambda k: self.text_at(site.args[k].const)
                             if k < len(site.args) and site.args[k].const is not None else None)

    def text_at(self, a: int | None, cap: int = 4000) -> str | None:
        """The NUL-terminated text at a, or None when it is not text."""
        if a is None:
            return None
        sec = self.b.section_for(a)
        if sec is None or sec.nobits or sec.exec:
            return None
        raw = self.b.read(a, cap)
        end = raw.find(b"\0")
        raw = raw[:end] if end >= 0 else raw
        if end < 0 and len(raw) < cap:
            return None
        try:
            s = raw.decode("utf-8")
        except UnicodeDecodeError:
            return None
        return None if any(ord(c) < 0x20 and c not in "\t\n\r\f\v\a\b\x1b" or ord(c) == 0x7F for c in s) else s

    # ---------------------------------------------------------------- who reads the result
    def users(self, f) -> tuple[int, int, int]:
        """(callers that read rax after calling f, callers that never do, others) among direct calls."""
        if f.lo in self._users:
            return self._users[f.lo]
        yes = no = other = 0
        self._users[f.lo] = 0, 0, 0  # a function that jumps to itself says nothing about its result
        for x in self.b.xref_index().get(f.lo, [])[:MAX_CALLERS]:
            if x.flow != "call":
                g = function_at(self.b, x.addr) if x.flow in ("jump", "cjump") else None
                up = self.users(g) if g is not None and g.lo != f.lo else (0, 0, 1)
                yes += up[0] > 0  # it returns what f returns
                no += up[0] == 0 and up[1] > 0 and not up[2]
                other += up[0] == 0 and (up[2] > 0 or not up[1])
                continue
            r = self._reads_after(x.end, ix.Register.RAX)
            yes += r is True
            no += r is False
            other += r is None
        self._users[f.lo] = yes, no, other
        return self._users[f.lo]

    def _reads_after(self, a: int, reg) -> bool | None:
        """Is reg read before it is written, from a on? None when the function returns first or it gets long."""
        g = function_at(self.b, a - 1)
        if g is None:
            return None
        if g.lo not in self._insns:
            self._insns[g.lo] = {i.addr: i for i in self.b.decode(g.lo, g.hi)}
        code, info = self._insns[g.lo], ix.InstructionInfoFactory()
        seen, todo, vague = set(), [a], False
        while todo:
            a = todo.pop()
            if a in seen:
                continue
            seen.add(a)
            ins = code.get(a)
            if ins is None or len(seen) > 400 or ins.flow in ("ret", "ijump", "invalid"):
                vague = True
                continue
            if ins.flow in ("call", "icall"):
                if ins.flow == "icall" and "rax" in ins.text:
                    return True
                continue
            dec = next(iter(ix.Decoder(64, self.b.read(ins.addr, ins.length), ip=ins.addr)))
            rd = wr = False
            same = ins.mnemonic in ("xor", "sub", "pxor", "xorps") and dec.op_count == 2 and dec.op0_kind == dec.op1_kind == \
                ix.OpKind.REGISTER and dec.op0_register == dec.op1_register
            for u in info.info(dec).used_registers():
                if ix.RegisterExt.full_register(u.register) != ix.RegisterExt.full_register(reg):
                    continue
                rd |= not same and u.access in (ix.OpAccess.READ, ix.OpAccess.READ_WRITE, ix.OpAccess.COND_READ,
                                                ix.OpAccess.READ_COND_WRITE)
                wr |= u.access in (ix.OpAccess.WRITE, ix.OpAccess.READ_WRITE)
            if rd:
                return True
            if wr:
                continue
            if ins.flow in ("jump", "cjump"):
                if ins.target in code:
                    todo.append(ins.target)
                else:
                    vague = True
                if ins.flow == "jump":
                    continue
            todo.append(ins.end)
        return None if vague else False

    # ---------------------------------------------------------------- what its callees do
    def direct(self, x: Facts) -> dict[str, set[str]]:
        """Effects of the library calls a function makes itself, by kind (effects.py)."""
        out: dict[str, set[str]] = {}
        for site, _ in x.calls:
            if site.name and self.own(site.target) is None:
                k = effects.kind_of(site.name)
                if k:
                    out.setdefault(k[0], set()).add(k[1])
        return out

    def reach(self, lo: int) -> tuple[dict[str, set[str]], bool]:
        """(effects by kind of everything lo calls, and what that calls; whether all of it was followed)."""
        seen, todo, out, whole = {lo}, [lo], {}, True
        while todo:
            x = self.facts.get(todo.pop())
            if x is None:
                whole = False
                continue
            whole = whole and not x.kernel
            for k, names in self.direct(x).items():
                out.setdefault(k, set()).update(names)
            for site, _ in x.calls:
                g = self.own(site.target)
                if g is not None:
                    if g.lo not in seen:
                        seen.add(g.lo)
                        todo.append(g.lo)
                elif site.name is None:
                    whole = False
        return out, whole


# -------------------------------------------------------------------------------- gathering
_XMM = {getattr(ix.Register, f"{w}MM{k}"): k for w in "XYZ" for k in range(8)}  # the registers that pass floating-point values


def _constant(mn: str, code) -> bool:
    """Does a vector instruction make a constant of a register (xorps xmm0, xmm0), whatever it held? Not so
    mulsd xmm0, xmm0: that squares it."""
    n, m = code.op_count, mn.removeprefix("v")
    if m.startswith("pternlog"):
        return code.immediate8 in (0, 0xFF)
    return m.startswith(("pxor", "xorp", "psub", "pcmpeq", "pcmpgt", "pandn", "andnp")) and n >= 2 \
        and code.op_kind(n - 1) == code.op_kind(n - 2) == ix.OpKind.REGISTER and code.op_register(n - 1) == code.op_register(n - 2)


def _accesses(ex: Exec, s, code) -> list[tuple[X, int, bool, bool]]:
    """(address, bytes, read, written) of each place in memory one instruction touches."""
    mn = sx._MN.get(code.mnemonic, "")
    if mn in ("lea", "nop") or mn.startswith("prefetch") or code.is_vsib:
        return []
    out = []
    info = None
    for i in range(code.op_count):
        k = code.op_kind(i)
        if k == ix.OpKind.MEMORY:
            a = ex.addr_of(s, code)
        elif k in (ix.OpKind.MEMORY_ESRDI, ix.OpKind.MEMORY_ESEDI, ix.OpKind.MEMORY_SEG_RDI, ix.OpKind.MEMORY_SEG_EDI):
            a = s.regs["rdi"]
        elif k in (ix.OpKind.MEMORY_SEG_RSI, ix.OpKind.MEMORY_SEG_ESI):
            a = s.regs["rsi"]
        else:
            continue
        info = info or ix.InstructionInfoFactory().info(code)
        acc = info.op_access(i)
        n = ix.MemorySizeInfo(code.memory_size).size
        if code.has_rep_prefix or code.has_repne_prefix:
            n = 0  # any number of bytes
        out.append((a, n, acc in (ix.OpAccess.READ, ix.OpAccess.READ_WRITE, ix.OpAccess.COND_READ, ix.OpAccess.READ_COND_WRITE),
                    acc in (ix.OpAccess.WRITE, ix.OpAccess.READ_WRITE, ix.OpAccess.COND_WRITE, ix.OpAccess.READ_COND_WRITE)))
    return out


def _deps(flow: Flow, v: X, memo: dict) -> frozenset[str]:
    """The registers whose value on entry v was made from, through joins, loops and loads."""
    if v not in memo:
        memo[v] = frozenset(n[:-1] for n in demand(flow, [v]) if n.endswith("0") and n[:-1] in sx.GPR64)
    return memo[v]


def gather(p: Program, flow: Flow) -> Facts:
    b, bd, ex = p.b, flow.bd, flow.ex
    owner = {i.addr: s for s in bd.order for i in bd.blocks[s].insns}
    x = Facts(bd, flow, owner)
    stores: list[tuple[X, int, X]] = []
    pend: list = []  # (instruction, values read) decided once the joins are known
    spills: list[tuple[int, X]] = []
    saved: dict[X, int] = {}  # stack slot -> the argument register kept there
    xmm_written: dict[int, set[int]] = {}
    factory = ix.InstructionInfoFactory()

    def see(ins, s) -> None:
        blk = owner[ins.addr]
        code = ex.fetch(ins.addr)
        if code is None:
            return
        mn = sx._MN.get(code.mnemonic, "")
        value = None
        acc = _accesses(ex, s, code) if ins.flow in ("other", "icall", "ijump") else []
        if mn in KERNEL:
            x.kernel.append(ins.addr)
        elif ins.flow == "other" and not any(wr for *_, wr in acc) and mn not in _PLAIN and hidden_write(code):
            x.hidden |= mn not in ("pushfq", "pushfd", "pushf", "enter")
        x.hidden |= code.is_vsib
        for a, n, rd, wr in acc:
            if mn in ("push", "pop"):
                continue
            if wr:
                if mn == "mov":
                    value = ex.get(s, code, 1, n * 8)
                elif mn.startswith("set") and code.condition_code != ix.ConditionCode.NONE:
                    value = ex.cond(s, sx._CC[code.condition_code])
                elif mn in ("add", "sub", "inc", "dec", "or", "and", "xor") and n:
                    value = ("step", mn, ex.get(s, code, 1, n * 8) if code.op_count > 1 else sx.C(1, n * 8))
                elif mn[:4] == "stos":
                    value = sx.trunc(s.regs["rax"], 8 * (ix.MemorySizeInfo(code.memory_size).size or 1))
                else:
                    value = None
            sb = stack_base(a)
            if sb is None or not (sb[1] < 0 or sb[0] is not S("rsp0")):
                if rd and not (wr and mn == "mov"):
                    x.mem.append(Mem(ins.addr, a, n, False, None, blk))
                    if sb is not None and sb[2] and not p.win and 8 <= sb[1] < 264 and sb[1] % 8 == 0:
                        x.stacked = max(x.stacked, sb[1] // 8)
                if wr:
                    x.mem.append(Mem(ins.addr, a, n, True, value, blk))
            elif wr and isinstance(value, X):
                spills.append((ins.addr, value))
                if n == 8 and value.op == "s" and value.a[0][:-1] in p.regs and sb[2]:
                    saved.setdefault(a, p.regs.index(value.a[0][:-1]))
                if value.op == "c" and n == 4 and sb[2]:
                    stores.append((a, n, value))
            pend.append(a)
        if ins.flow in ("call", "icall"):
            pass  # read back from ex.sites once the block has run
        elif ins.flow == "cjump":
            if code.condition_code != ix.ConditionCode.NONE:
                c = ex.cond(s, sx._CC[code.condition_code])
                x.tests.append((ins.addr, c, blk))
                pend.append(c)
            if blk in bd.exits:
                t = bd.exits[blk]
                x.leaves[blk] = t
                x.calls.append((Site(ins.addr, t, ex.name(t), ex._args(s), None, [], True, t in p.noreturn), blk))
        elif ins.flow == "ret":
            x.rets.append((ins.addr, s.regs["rax"], blk))
        elif ins.flow == "jump":
            if blk in bd.exits:
                t = bd.exits[blk]
                x.calls.append((Site(ins.addr, t, ex.name(t), ex._args(s), None, [], True, t in p.noreturn), blk))
        elif ins.flow == "ijump" and ins.addr in cfg._switches(b):
            pend.append(ex.get(s, code, 0, ex.bits))
        elif ins.flow == "ijump":
            c = ex.indirect(ins.addr)
            through = ex.get(s, code, 0, ex.bits)
            x.calls.append((Site(ins.addr, None, c, ex._args(s), through, [], True), blk))
            if c is not None and ins.addr in bd.lost:
                bd.lost.remove(ins.addr)
            pend.append(through)
        # an instruction symex does not model reads a register: what it holds is used
        if ins.flow == "other" and mn not in _PLAIN and not mn.startswith(("nop", "endbr", "prefetch")):
            for u in factory.info(code).used_registers():
                full = ix.RegisterExt.full_register(u.register)
                fam = sx._REGNAME.get(full)
                if fam in s.regs and u.access not in (ix.OpAccess.WRITE, ix.OpAccess.COND_WRITE, ix.OpAccess.NONE):
                    pend.append(s.regs[fam])
        if ins.flow == "other" and any(code.op_register(k) in _XMM for k in range(code.op_count)):
            wrote = xmm_written.setdefault(blk, set())
            uses = [(_XMM[u.register], u.access) for u in factory.info(code).used_registers() if u.register in _XMM]
            if not _constant(mn, code) and not (mn.removeprefix("v").startswith("mova") and x.variadic is not None):
                x.xmm |= {k for k, how in uses if how in (ix.OpAccess.READ, ix.OpAccess.READ_WRITE, ix.OpAccess.COND_READ)
                          and k not in wrote and not any(k in xmm_written.get(d, ()) for d in _doms(flow, blk))}
            for k, how in uses:  # after the reads: vdivsd xmm0, xmm0, xmm1 reads the old xmm0
                if how in (ix.OpAccess.WRITE, ix.OpAccess.READ_WRITE):
                    wrote.add(k)
                    x.sets_xmm0 |= k == 0
        if mn == "test" and ins.text == "test al, al" and s.regs["rax"] is S("rax0"):
            x.variadic = -1

    flow.visit(see)
    td = flow.tidy
    for m in x.mem:
        m.addr = td(m.addr)
        m.value = td(m.value) if isinstance(m.value, X) else (*m.value[:2], td(m.value[2])) if m.value else None
    x.tests = [(at, td(c), blk) for at, c, blk in x.tests]
    x.rets = [(at, td(v), blk) for at, v, blk in x.rets]
    spills = [(at, td(v)) for at, v in spills]
    pend = [td(v) for v in pend]
    for c, _ in x.calls:
        c.args = [td(v) for v in c.args]
        c.through = td(c.through) if c.through is not None else None
    for at, site in sorted(ex.sites.items()):
        if at in owner and not any(c.at == at for c, _ in x.calls):
            site.noreturn = site.noreturn or site.target in p.noreturn
            x.calls.append((site, owner[at]))
    x.calls.sort(key=lambda r: r[0].at)
    # call clobbers every xmm register, and a value read after one is not this function's argument
    if any(not c.tail for c, _ in x.calls) and x.xmm and not x.variadic:
        x.xmm = {k for k in x.xmm if _xmm_from_entry(p, flow, k)}
    memo: dict = {}
    pend += [m.value if isinstance(m.value, X) else m.value[2] for m in x.mem if m.value is not None]
    x.used |= {n[:-1] for n in demand(flow, pend) if n.endswith("0")}
    first = _saved_from(saved, len(p.regs)) if ex.past and not p.win else None
    if x.variadic is None and first is None:
        for _, v in spills:
            if v.op in ("s", "trunc") and v.syms() and next(iter(v.syms()))[:-1] in p.regs:
                x.used |= _deps(flow, v, memo)
    else:
        x.variadic = _named(stores)
        if x.variadic < 0 and first is not None:
            x.variadic = first
    for _, v, _blk in x.rets:
        d = _deps(flow, v, memo)
        if d and flow.expand(v) is not None and all(y is not S(r + "0") for y, _ in flow.expand(v) or [] for r in sx.GPR64):
            x.used |= d
        elif d and any(y is not S("rax0") for y, _ in flow.expand(v) or []):
            x.used |= d
    x.used &= set(p.regs)
    for site, _ in x.calls:
        carry: dict[int, set[str]] = {}
        for j, v in enumerate(site.args[:len(p.regs)]):
            d = _deps(flow, v, memo) & set(p.regs)
            if not d:
                continue
            carry[j] = set(d)
        if carry:
            x.passes.append((site, carry))
    return x


_PLAIN = frozenset("""mov movzx movsx movsxd lea add sub cmp and or xor test adc sbb inc dec neg not shl sal shr sar imul mul div idiv
cdqe cwde cbw cdq cqo cwd xchg push pop leave""".split())


def _doms(flow: Flow, s: int):
    while True:
        up = flow.idom.get(s)
        if up is None or up == s:
            return
        yield up
        s = up


def _xmm_from_entry(p: Program, flow: Flow, k: int) -> bool:
    """Is xmm k read before any call or write, on some way from the entry?"""
    bd, factory = flow.bd, ix.InstructionInfoFactory()
    seen, todo = set(), [bd.f.lo]
    while todo:
        s = todo.pop()
        if s in seen or s not in bd.blocks:
            continue
        seen.add(s)
        for ins in bd.blocks[s].insns:
            if ins.flow in ("call", "icall"):
                break
            code = flow.ex.fetch(ins.addr)
            if code is None:
                break
            acc = [u.access for u in factory.info(code).used_registers() if _XMM.get(u.register) == k]
            same = _constant(ins.mnemonic, code)
            if any(a in (ix.OpAccess.READ, ix.OpAccess.READ_WRITE, ix.OpAccess.COND_READ) for a in acc) and not same:
                return True
            if acc:
                break
        else:
            todo += bd.blocks[s].succs
    return False


def _named(stores: list[tuple[X, int, X]]) -> int:
    """How many named arguments a variadic function has: va_start stores 8 times that, then 48 or more."""
    at = {a: v.a[0] for a, _, v in stores}
    for a, v in at.items():
        nxt = at.get(sx.add(a, sx.C(4, a.w)))
        if v % 8 == 0 and v <= 48 and nxt is not None and nxt >= 48 and nxt % 16 == 0:
            return v // 8
    return -1


def _saved_from(saved: dict[X, int], n: int) -> int | None:
    """The first register of a run up to the last argument register, kept side by side in order: where
    a function that takes any number of arguments (and no floating-point one) puts those it has no name for."""
    for a, j in saved.items():
        if j == n - 1:
            while j and saved.get(sx.add(a, sx.C(-8 * (n - j), a.w))) == j - 1:
                j -= 1
            return j
    return None


# -------------------------------------------------------------------------------- one contract
class _Maker:
    def __init__(self, p: Program, f, x: Facts):
        self.p, self.f, self.x, self.w = p, f, x, Words(p, x)
        self.c = Contract(f.lo, f.hi, f.name, nargs=p.nargs.get(f.lo))
        self.known = {"inputs": True, "outputs": True, "effects": True}

    def conds(self, blk: int, *more) -> list:
        return self.x.flow.needed(blk) + [m for m in more if m]

    def fact(self, at: int, kind: str, text: str, conds: list, blk: int, **more) -> str:
        """Keeps a fact and gives its line."""
        self.c.facts.append(Fact(at, kind, text, conds, blk, **more))
        return f"{at:#x}: {text}{self.w.when(conds)}"

    # ---------------------------------------------------------------- inputs
    def takes(self) -> None:
        p, x, c = self.p, self.x, self.c
        n = c.nargs or 0
        regs = p.regs
        what = [f"arg{k + 1} ({regs[k] if k < len(regs) else 'on the stack'})" for k in range(n)]
        if x.variadic is not None:
            if x.variadic < 0:
                t = f"takes {n} named argument{'s' if n != 1 else ''} or more, and any number after them"
                self.known["inputs"] = False
            else:
                t = f"takes {n} named argument{'s' if n != 1 else ''} and any number after them"
        elif x.xmm:
            fp = ", ".join(f"xmm{k}" for k in sorted(x.xmm))
            t = (f"takes {n} whole-number or pointer argument{'s' if n != 1 else ''}" if n else "takes") + \
                f"{' and' if n else ''} floating-point values in {fp}"
        else:
            t = f"takes {n} argument{'s' if n != 1 else ''}" if n else "takes no arguments"
        if p.unsure.get(self.f.lo) and x.variadic is None:
            t = f"takes at least {n} argument{'s' if n != 1 else ''}" if n else "reads no argument itself; it may pass some on"
            self.known["inputs"] = False
        c.inputs.append(f"{self.f.lo:#x}: {t}" + (": " + ", ".join(what) if what else ""))

    def arguments(self) -> None:
        p, x, c, w = self.p, self.x, self.c, self.w
        for k in range(min(c.nargs or 0, len(p.regs))):
            r = p.regs[k]
            me = S(r + "0")
            fixed: dict[tuple[bool, int, int], int] = {}
            moving: dict[tuple[bool, int], int] = {}
            for m in x.mem:
                if x.flow.roots(m.addr) != {("arg", r)}:
                    continue
                off, terms = sx._lin_parts(m.addr)
                if terms == {me: 1}:
                    fixed.setdefault((m.write, sx.signed(off, 64), m.size), m.at)
                else:
                    moving.setdefault((m.write, m.size), m.at)
            parts, at = [], []
            for write, verb in ((False, "reads"), (True, "writes")):
                fx = sorted((o, n) for wr, o, n in fixed if wr == write)
                mv = sorted(n for wr, n in moving if wr == write)
                bits = [f"{SIZE.get(n, 'a run of bytes')} {'+' if o >= 0 else '-'}{abs(o):#x}" for o, n in fx[:10]]
                if len(fx) > 10:
                    bits.append(f"{len(fx) - 10} more offsets")
                if mv:
                    bits.append("/".join(dict.fromkeys(SIZE.get(n, "a run of bytes") for n in mv)) + " at offsets that vary")
                if bits:
                    parts.append(f"{verb} " + ", ".join(bits))
                at += [a for (wr, _, _), a in fixed.items() if wr == write] + [a for (wr, _), a in moving.items() if wr == write]
            if parts:
                c.inputs.append(f"{min(at):#x}: arg{k + 1} is used as an address: " + "; ".join(parts))
            tests: dict[str, int] = {}
            for a, cd, blk in x.tests:
                if not self._about(cd, r + "0"):
                    continue
                few = x.flow.member(cd, x.flow.needed(blk))
                if few is not None:
                    few.no = False
                t = w.cond(few if few is not None else cd.a[0] if cd.op == "lnot" else cd)
                if t and len(t) < 100:
                    tests.setdefault(re.sub(r"@0x[0-9a-f]+", "", t), a)
            for t, a in list(tests.items())[:5]:
                c.inputs.append(f"{a:#x}: tests whether {t}")

    def _about(self, c, name: str) -> bool:
        """Is a condition on the argument itself, or on memory it points to (not on a call's result)?"""
        todo, seen = list(c.syms()), set()
        while todo:
            n = todo.pop()
            if n == name:
                return True
            if n not in seen and n in self.x.flow.ex.loads:
                todo += self.x.flow.ex.loads[n][0].syms()
            seen.add(n)
        return False

    def reads(self) -> None:
        """Variables of the program it reads, and reads nobody could place."""
        x, w = self.x, self.w
        got: dict[str, int] = {}
        for m in x.mem:
            if m.write:
                continue
            r = x.flow.roots(m.addr)
            if m.addr.op == "c":
                if m.addr.a[0] in self.p.b.got_names:
                    continue
                t = w.at(m.addr, m.size)
                if t and not self._constant(m.addr.a[0]):
                    got.setdefault(t, m.at)
            elif r and all(k[0] == "const" for k in r):
                t = w.place(min(r)[1])
                sec = self.p.b.section_for(min(r)[1])
                if sec is not None and "w" in (sec.flags or "").lower():
                    got.setdefault(f"{t}[...]", m.at)
            elif not r or any(k[0] in ("unknown", "either") for k in r):
                self.known["inputs"] = False
        rows = sorted(got.items(), key=lambda r: r[1])
        for i in range(0, min(len(rows), 36), 6):
            part = rows[i:i + 6]
            self.c.inputs.append(f"{part[0][1]:#x}: reads " + ", ".join(t for t, _ in part)
                                 + (f" and {len(rows) - 36} more variables" if i == 30 and len(rows) > 36 else ""))

    def _constant(self, a: int) -> bool:
        sec = self.p.b.section_for(a)
        return sec is not None and "w" not in (sec.flags or "").lower()

    # ---------------------------------------------------------------- outputs
    def ret_text(self, y: X) -> str | None:
        if y.op == "or" and any(k.op == "and" and any(c.op == "c" and c.a[0] & 0xFF == 0 for c in k.a) for k in y.a):
            y = lowest(y, 8)  # only al was set
        if y.op == "c":
            v = y.a[0]
            if v in self.w.addrs:
                return self.w.const(v, 64)
            if v >> 32 == 0 or v >> 31 == 0x1FFFFFFFF:  # an int, or a long that an int holds as well
                return self.w.number(v & 0xFFFFFFFF, 32)
            return f"{v:#x}"
        t = self.w.val(y)
        return t if t is None or len(t) <= 110 else None

    def returns(self) -> None:
        p, x, c = self.p, self.x, self.c
        if self.f.lo in p.noreturn:
            c.never_returns = True
            c.outputs.append(f"{self.f.lo:#x}: never returns")
            return
        yes, no, other = p.users(self.f)
        tails = [(s, blk) for s, blk in x.calls if s.tail and not s.noreturn]
        if no and not yes and not other:
            n = f"none of the {no} calls to it reads" if no > 1 else "the one call to it does not read"
            c.outputs.append(f"{self.f.lo:#x}: no result is used: {n} eax after it returns")
            return
        rows: dict[str, tuple[int, list[list]]] = {}
        unknown = untouched = 0
        for at, v, blk in x.rets:
            leaves = x.flow.expand(v)
            if leaves is None:
                unknown += 1
                continue
            for y, path in leaves:
                if y is S("rax0") or y is sx.trunc(S("rax0"), 32):
                    untouched += 1
                    continue
                conds = x.flow.along(path, blk)
                y = self.w.settled(y, conds)
                t = self.ret_text(y)
                r = re.fullmatch(r"ret@(0x[0-9a-f]+)", y.a[0]) if y.op == "s" else None
                if r:
                    s = self.w.sites.get(int(r[1], 16))
                    if s is not None and s.name and p.own(s.target) is None and libsigs.bare(s.name) in libsigs.VOID:
                        untouched += 1
                        continue
                bit = y
                while bit.op == "zext":
                    bit = bit.a[0]
                if bit.w == 1 or bit.op == "and" and any(k.const == 1 for k in bit.a):
                    few = x.flow.member(bit, conds)
                    said = self.w.cond(few) if few is not None else None
                    t = f"({said})" if said else t
                if t is None:
                    unknown += 1
                    continue
                where = path[-1][0] if path else blk
                rows.setdefault(t, (where, []))[1].append(conds)
                c.facts.append(Fact(where, "return", f"return {t}", conds, blk, value=y))
        for s, blk in tails:
            if s.name and p.own(s.target) is None and libsigs.bare(s.name) in libsigs.VOID:
                untouched += 1
                continue
            e = x.flow.edge.get((blk, -(s.target or 0)))
            conds = x.flow.needed(blk) + ([e] if e else [])
            rows.setdefault(f"what {self.w.call(s)} returns", (s.at, []))[1].append(conds)
            c.facts.append(Fact(s.at, "return", f"return what {self.w.call(s)} returns", conds, blk, site=s))
        if unknown:
            self.known["outputs"] = False
        if not rows and not unknown:
            t = "sets no result" if untouched else "has no way back found" if x.body.lost else "never returns"
            c.never_returns = t == "never returns"
            c.outputs.append(f"{self.f.lo:#x}: {t}")
            return
        plain = any(y.op == "c" for _, v, _ in x.rets for y, _ in x.flow.expand(v) or [])
        verb = "returns" if yes or plain else "leaves in eax"
        for t, (where, ways) in sorted(rows.items(), key=lambda r: r[1][0])[:12]:
            w = self.w.any_of(ways)
            c.outputs.append(f"{where:#x}: {verb} {t}" + (f", only when {w}" if w else " on the other ways" if len(rows) > 1 and not unknown else ""))
        if len(rows) > 12:
            c.outputs.append(f"; and {len(rows) - 12} more results")
        if verb != "returns":
            c.outputs.append("; no caller seen reads eax after it: that may be left over and not a result")
        if unknown:
            c.outputs.append(f"; on {unknown} more way{'s' if unknown > 1 else ''} the result is one this view cannot put in words")

    def writes(self) -> None:
        x, w = self.x, self.w
        rows: list[str] = []
        for m in x.mem:
            if not m.write:
                continue
            t = w.at(m.addr, m.size) if m.size else None
            mine = x.flow.roots(m.addr) == {("stack",)}
            if mine and t is None:
                continue
            if t is None and m.addr.op != "c" and (q := w.val(m.addr)):
                t = f"bytes from {q} on"
            if t is None or m.addr.op == "s" and m.addr.a[0].startswith("fs:"):
                self.known["outputs"] = False
                continue
            v = m.value if m.value is None or isinstance(m.value, tuple) else w.then(m.value, m.block, m.at)
            if isinstance(v, tuple):
                if mine:
                    continue
                _, mn, by = v
                q = w.val(by)
                op = {"add": "+=", "inc": "+=", "sub": "-=", "dec": "-=", "or": "|=", "and": "&=", "xor": "^="}[mn]
                rows.append(self.fact(m.at, "write", f"writes {t} {op} {q}" if q else f"writes {t}", self.conds(m.block), m.block,
                                      addr=m.addr, step=(mn, by)))
                continue
            q = w.vague(v, char=v.w == 8) if v is not None else "?"
            q = None if "?" == q else q
            if mine:  # nobody outside sees it, but what an option does may be done to a buffer first
                self.c.facts.append(Fact(m.at, "local", f"writes {t} = {q}" if q else f"writes {t}", self.conds(m.block), m.block,
                                         addr=m.addr, value=v))
                continue
            rows.append(self.fact(m.at, "write", f"writes {t} = {q}" if q else f"writes {t}", self.conds(m.block), m.block,
                                  addr=m.addr, value=v))
        self.c.outputs += rows[:60]
        if len(rows) > 60:
            self.c.outputs.append(f"; and {len(rows) - 60} more writes")

    # ---------------------------------------------------------------- effects
    def calls(self) -> None:
        p, x, c, w = self.p, self.x, self.c, self.w
        n = 0
        for s, blk in x.calls:
            if s.name and "stack_chk_fail" in s.name:
                continue
            if s.name is None and s.target is None:
                self.known["effects"] = False
            n += 1
            e = x.flow.edge.get((blk, -(s.target or 0))) if s.tail else None
            ln = self.fact(s.at, "call", f"\x03{s.at:x}\x04call {w.call(s)}", self.conds(blk, e), blk, site=s)
            if n <= 90:
                c.effects.append(ln)
        if n > 90:
            c.effects.append(f"; and {n - 90} more calls")
        for at in x.kernel:
            c.effects.append(f"{at:#x}: asks the kernel directly ({sx._MN.get(x.flow.ex.fetch(at).mnemonic)}), which can read and write memory")
            self.known = dict.fromkeys(self.known, False)
        if x.hidden:
            self.known["inputs"] = self.known["outputs"] = False
        if x.body.lost:
            self.known = dict.fromkeys(self.known, False)
            c.effects.append(f"; not followed: the jump at {', '.join(f'{a:#x}' for a in x.body.lost[:6])}")
        own = p.direct(x)
        far, whole = p.reach(self.f.lo)
        c.reaches = {k: sorted(v) for k, v in far.items()}
        more = {k: sorted(v - own.get(k, set())) for k, v in far.items() if v - own.get(k, set())}
        for k, names in more.items():
            c.effects.append(f"; through the functions it calls it also {k}: {', '.join(names[:8])}"
                             + (f" and {len(names) - 8} more" if len(names) > 8 else ""))
        if not whole and c.effects:
            c.effects.append("; some code it reaches was not followed (a call through a pointer, a system call made directly, or a function too large to read)")
        if not n and not x.kernel and not any(o for o in c.outputs if ": writes " in o) and self.known["outputs"] and not x.body.lost:
            c.effects.append(f"{self.f.lo:#x}: calls nothing and changes no memory outside its own frame")

    def make(self) -> Contract:
        self.takes()
        self.arguments()
        self.reads()
        self.returns()
        self.writes()
        self.calls()
        c = self.c
        c.known, c.words = self.known, self.w
        c.names = self.w.name(c.inputs + c.outputs + c.effects)
        c.inputs, c.outputs, c.effects = ([self.w.fill(t) for t in rows] for rows in (c.inputs, c.outputs, c.effects))
        parts = " and ".join(f"[{lo:#x}, {hi:#x})" for lo, hi in self.x.body.ranges)
        whole = [k for k in ("inputs", "outputs", "effects") if self.known[k]]
        head = [f"; contract of {self.f.name} {parts}, computed from its code, every way through it. argN is its Nth argument, "
                "dword[a] the 4 bytes at address a, f(x) the result of that call, <u an unsigned compare.",
                "; \"only when\" lists branch conditions every way to that line has passed; there may be others"]
        tail = ["; nothing is left out of: " + ", ".join(whole)] if whole else []
        rows = c.inputs + c.names + c.outputs + c.effects
        if len(rows) > MAX_LINES:
            rows = rows[:MAX_LINES] + [f"; and {len(rows) - MAX_LINES} more lines"]
        c.lines = head + rows + tail
        return c


def contract(p: Program, f) -> Contract:
    x = p.facts.get(f.lo)
    if f.lo in p.within and p.facts.get(p.within[f.lo]) is not None:
        up = next(g for g in p.funcs if g.lo == p.within[f.lo])
        return Contract(f.lo, f.hi, f.name, [f"{f.lo:#x}: a part of {up.name} the compiler moved here; read with it"], None,
                        dict.fromkeys(("inputs", "outputs", "effects"), False), part_of=up.lo)
    if x is None:
        return Contract(f.lo, f.hi, f.name, [], None, dict.fromkeys(("inputs", "outputs", "effects"), False))
    return _Maker(p, f, x).make()


def compute(b, deadline: float | None = None, last: set[int] | frozenset = frozenset()) -> tuple[Program, list[Contract]]:
    """The program's facts and one contract for each function. deadline is on time.monotonic()'s clock: main
    comes first and then the smallest, so that short of time the most functions are read; those in last
    (toolchain library code) come after all others."""
    now = time.monotonic()
    p = Program(b, deadline and now + 0.6 * (deadline - now), last)  # the rest is for wording
    p.run()
    out = {}
    for f in p.order:
        if deadline is not None and time.monotonic() > deadline and p.facts.get(f.lo) is not None:
            p.facts[f.lo], p.skipped[f.lo] = None, "out of time"
        out[f.lo] = contract(p, f)
    return p, [out[f.lo] for f in p.funcs]
