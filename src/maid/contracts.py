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
from .dataflow import _WRITE, KERNEL, Body, Exec, Flow, In, Site, Ways, body, demand, hidden_write, lowest, stack_base
from .inventory import function_at, function_starting, inventory
from .morefacts import drops_return
from .symex import S, X
from .words import INTS, SIZE, Words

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
    onstack: set[tuple[int, int]] = field(default_factory=set)  # (offset, bytes) its own code reads of what callers put on the stack
    variadic: int | None = None  # named arguments of a function that takes any number (-1: not known)
    sets_xmm0: bool = False
    leaves: dict[int, int] = field(default_factory=dict)  # block -> function a conditional jump leaves to
    padded: set[int] = field(default_factory=set)  # returns where rax holds only what a push that aligned the stack put there
    kernel: list[int] = field(default_factory=list)  # system calls made without a library function
    hidden: bool = False  # an instruction reads or writes memory at an address this view cannot name
    frame: list[tuple[int, int, X, int, X | None]] = field(default_factory=list)  # (instruction, block, address, bytes, value) stored in its own frame
    linked: list[X] = field(default_factory=list)  # addresses it puts into its own frame, where others may find them
    vague: bool = False  # a branch or value rests on flags whose source is not known: it may read more


@dataclass
class Tally:
    """What a loop adds up, as bench/emucheck.py counts it: start, and step once for each time round that is counted."""
    head: int
    start: X
    step: X
    last: bool  # whether the time round in which the loop is left counts too
    times: X | None  # how many are counted, when that is known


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
    way: bool = False  # one of the places this instruction writes to, each on other ways to it
    tally: Tally | None = None  # for a result said to be a count or a sum over the times round a loop
    first: tuple | None = None  # for one said to be the first of its kind: (loop head, the conditions it is the first to pass)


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


# library functions that run code of the program they are given a pointer to
CALLBACKS = frozenset("""qsort qsort_r bsearch lsearch lfind tsearch tfind tdelete twalk twalk_r tdestroy hsearch ftw nftw fts_open scandir
scandirat glob pthread_create pthread_once call_once thrd_create dl_iterate_phdr makecontext obstack_free __cxa_throw exit error
""".split())

# they bring code into a program that its file does not name
LOADS = frozenset("dlopen dlmopen LoadLibraryA LoadLibraryW LoadLibraryExA LoadLibraryExW LdrLoadDll".split())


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
        self._pointed: set[int] | None = None
        self._open: bool | None = None  # whether code that is not here may hand it pointers to more of the like
        self._given: set[int] = set()  # the functions there is a pointer to, or that a library may find by name
        self.stops = self._stops()
        self.noreturn = self._noreturn()
        self.nargs: dict[int, int | None] = {}
        self._insns: dict[int, list] = {}
        self._users: dict[int, tuple[int, int, int]] = {}
        self._reach: dict[int, dict[str, set[str]]] = {}
        self._kept: dict[int, frozenset[str]] = {}
        self.back: dict[int, frozenset[int]] = {}  # function -> its calls that may write below an address in its frame they were given
        self._steps: dict[int, frozenset[int]] | None = None
        self._sets: dict[int, tuple[frozenset[str], frozenset[int]] | None] = {}
        self._needs: dict[int, dict[str, int]] = {}
        self._touched: dict[int, tuple[frozenset[tuple[int, int]], bool] | None] = {}

    # ---------------------------------------------------------------- names
    def name(self, a: int) -> str | None:
        return self.b.name_of(a)

    def outer_name(self, a: int) -> str | None:
        """The name of a function that is not the program's own: only that says what it does."""
        return None if self.own(a) is not None else self.b.name_of(a)

    def import_at(self, a: int | None) -> str | None:
        return self.plt.get(a) if a is not None else None

    def own(self, a: int | None):
        """The program's function that starts at a, or None (an import stub, or no function)."""
        g = function_starting(self.b, a) if a is not None else None
        return g if g is not None and not _stub(self.b, g) and a not in self.plt else None

    # ---------------------------------------------------------------- functions that never come back
    def _stops(self) -> set[int]:
        """The calls of error() with a status other than 0. It ends the program then, and what stands after the call is
        other code: read on there, what that code does would seem to come after the message."""
        b, out, refs, info = self.b, set(), None, ix.InstructionInfoFactory()
        for insns in b.sweep().values() if not self.win else ():
            for k, i in enumerate(insns):
                n = self.outer_name(i.target) if i.flow == "call" and i.target is not None else \
                    next((b.got_names[r] for r in i.refs if r in b.got_names), None) if i.flow == "icall" else None
                if n is None or libsigs.bare(n) not in ("error", "error_at_line"):
                    continue
                refs = b.xref_index() if refs is None else refs
                for j in range(k - 1, max(-1, k - 24), -1):  # back to what sets the status, on the one way here
                    if insns[j].flow != "other" or insns[j].end != insns[j + 1].addr or refs.get(insns[j + 1].addr):
                        break
                    d = b.machine(insns[j].addr)
                    if d is None:
                        break
                    if any(ix.RegisterInfo(u.register).full_register == ix.Register.RDI and u.access in _WRITE for u in info.info(d).used_registers()):
                        if d.mnemonic == ix.Mnemonic.MOV and insns[j].imms and insns[j].imms[0] & 0xFFFFFFFF:
                            out.add(i.addr)
                        break
        return out

    def _noreturn(self) -> set[int]:
        out = {a for a, n in self.plt.items() if n.split("@")[0].lstrip("_") in ("longjmp", "siglongjmp", "longjmp_chk")}
        b = self.b
        code = {}
        for insns in b.sweep().values():
            for i in insns:
                code[i.addr] = i
        ends = {x.lstrip("_") for x in sx._NORET}

        def quits(ins) -> bool:
            """A call of a library function that ends the program. Not through a register: following each
            such call in a large program takes longer than all the rest."""
            if ins.flow == "icall":
                n = next((b.got_names[r] for r in ins.refs if r in b.got_names), "")
            else:
                n = self.outer_name(ins.target) or "" if ins.target is not None else ""
            return n.split("@")[0].lstrip("_") in ends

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
                if ins.flow in ("call", "icall") and b.caught(a):
                    return True  # by way of a handler
                if ins.flow == "call" and ins.target is not None and drops_return(b, ins.target):
                    return True
                if ins.flow in ("call", "icall") and (ins.target in out or a in self.stops or quits(ins)):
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

        late = False
        for _ in range(8):
            new = set()
            for k, f in enumerate(self.funcs):
                if k % 64 == 0 and self.deadline is not None and time.monotonic() > self.deadline:
                    late = True
                    break
                if f.lo not in out and not comes_back(f):
                    new.add(f.lo)
            if late:
                break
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
        if self._pointed is None:
            self._pointed = self.b.pointed_at()
        return g.lo in self._pointed

    # ---------------------------------------------------------------- registers a call leaves alone
    def _writes(self, g) -> tuple[frozenset[str], frozenset[int]] | None:
        """(registers a function's own instructions write, functions of the program it goes on to), or None when
        it runs code not seen here, which may write any."""
        if g.lo in self._sets:
            return self._sets[g.lo]
        got, to, info = set(), set(), ix.InstructionInfoFactory()
        tables = cfg._switches(self.b)
        for i in self.b.decode(g.lo, g.hi):
            if i.flow in ("call", "jump", "cjump") and not (i.flow != "call" and i.target is not None and g.lo <= i.target < g.hi):
                h = self.own(i.target) or (function_at(self.b, i.target) if i.target is not None and i.target not in self.plt else None)
                if h is None or _stub(self.b, h):
                    got = None
                    break
                to.add(h.lo)
            elif i.flow in ("icall", "invalid") or i.flow == "ijump" and i.addr not in tables or i.mnemonic in KERNEL:
                got = None
                break
            for u in info.info(next(iter(ix.Decoder(64, self.b.read(i.addr, i.length), ip=i.addr)))).used_registers():
                fam = sx._REGNAME.get(ix.RegisterExt.full_register(u.register))
                if fam and u.access not in (ix.OpAccess.READ, ix.OpAccess.COND_READ, ix.OpAccess.NONE):
                    got.add(fam)
        self._sets[g.lo] = None if got is None else (frozenset(got), frozenset(to))
        return self._sets[g.lo]

    def kept(self, a: int) -> frozenset[str]:
        """The registers a caller may lose in a call that the program's function at a, and all it calls, never writes."""
        g = self.own(a)
        if g is None or self.b.bitness != 64:
            return frozenset()
        if g.lo not in self._kept:
            left, seen, todo = set(sx.CALLER_SAVED_WIN if self.win else sx.CALLER_SAVED), {g.lo}, [g]
            while todo and left:
                got = self._writes(todo.pop()) if len(seen) < 200 else None
                left = left - got[0] if got is not None else set()
                for lo in (got[1] if got is not None else ()):
                    if lo not in seen:
                        seen.add(lo)
                        todo.append(function_at(self.b, lo))
            self._kept[g.lo] = frozenset(left)
        return self._kept[g.lo]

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
                bd = body(self.b, f, self.outer_name, self.noreturn, parts, self.stops)
                if bd is None:
                    self.skipped[f.lo] = "too large or not decodable"
                else:
                    ex = Exec(self.b)
                    ex.kept, ex.own, ex.back = self.kept, self.own, self.back.get(f.lo, frozenset())
                    out = gather(self, Flow(self.b, bd, ex))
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
        self._count()
        while again := [f for f in self.order if self.facts[f.lo] is not None and (got := self._stepping().get(f.lo))
                        and not got <= self.back.get(f.lo, frozenset())]:
            for f in again:  # what it shows then may make a caller of it one more
                self.back[f.lo] = self.back.get(f.lo, frozenset()) | self._steps[f.lo]
                del self.facts[f.lo]
                self.look(f)
            self._count()

    def _count(self) -> None:
        self._steps = None
        n = {}
        for f in self.funcs:
            x = self.facts[f.lo]
            if x is None:
                self.nargs[f.lo] = None
                continue
            n[f.lo] = max((self.regs.index(r) + 1 for r in x.used if r in self.regs), default=0)
            if x.variadic is not None and x.variadic >= 0:
                n[f.lo] = x.variadic
        self.unsure: dict[int, bool] = {lo: bool(x.kernel) or x.vague or bool(x.onstack and not self._words(x)) for lo in n if (x := self.facts[lo])}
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
        for lo in n:  # the stack takes arguments only once the registers are full
            x = self.facts[lo]
            if x.onstack and x.variadic is None:
                if n[lo] >= len(self.regs) and self._words(x):
                    n[lo] = len(self.regs) + self._words(x)
                else:
                    self.unsure[lo] = True
        self.nargs.update(n)

    # ---------------------------------------------------------------- code that writes below an address it is given
    def _calls_back(self, site: Site) -> bool:
        """Does a call run code of the program not known here: through a pointer, or by a library that is given one?"""
        n = libsigs.bare(site.name) if site.name else None
        return n is None or n in CALLBACKS or libsigs.takes(n)[0] is None

    def _final(self, s: Site) -> bool:
        """A library call that the program ends in: exit() may run code of the program too, and nothing reads the
        frame it was called from after that."""
        return s.noreturn and self.own(s.target) is None and "longjmp" not in (s.name or "")

    def _some(self, does) -> bool:
        """Does any function the program has a pointer to do this? Yes when it exports functions to code that is not
        here (a library, or a program that loads libraries as it runs): that can hand it pointers to its own."""
        if self._open is None:
            out = {f.lo for f in self.funcs if self.b.name_of(f.lo) in self.b.exports}
            self._open = bool(out) and (not self.b.program or any(libsigs.bare(n) in LOADS for n in self.b.imports))
            if self._pointed is None:
                self._pointed = self.b.pointed_at()
            refs, start = self.b.xref_index(), next((f for f in self.funcs if f.lo == self.b.entry), None)
            self._given = out | {f.lo for f in self.funcs if f.lo in self._pointed or any(  # or its address is taken in code
                r.flow not in ("call", "jump", "cjump") and not (start is not None and start.lo <= r.addr < start.hi)  # (main's, to start it)
                for r in refs.get(f.lo, []))}
        return self._open or any(lo in self._given for lo in does)

    def _stepping(self) -> dict[int, frozenset[int]]:
        """Function -> its calls that may write below an address in its own frame that they, or others before, were
        given: code that has the address of a structure's member may go back to where the structure starts
        (container_of). It does so from an argument, or from a pointer it finds where another put it."""
        if self._steps is not None:
            return self._steps
        back, kept, stray, gives, on = {}, {}, set(), {}, {}
        for lo, x in self.facts.items():
            if x is None:
                continue
            back[lo], kept[lo], gives[lo], on[lo] = set(), set(), [], set()
            memo: dict = {}

            def steps(v: X) -> None:
                for n, far in _origins(x.flow, v, memo):
                    if far and n.endswith("0") and n[:-1] in self.regs:
                        back[lo].add(n[:-1])
                    elif far and n != "rsp0":
                        stray.add(lo)
                        a = x.flow.ex.loads.get(n)
                        if a is not None and stack_base(a[0]) is not None:
                            back[lo].update(self.regs)  # it was put aside in the frame: any argument
            for m in x.mem:
                if m.write:
                    steps(m.addr)
                    if isinstance(m.value, X) and m.value.w == 64:
                        kept[lo].update(n if n == "rsp0" else n[:-1] for n, _ in _origins(x.flow, m.value, memo) if n.endswith("0"))
            for v in x.linked:
                kept[lo].update(n if n == "rsp0" else n[:-1] for n, _ in _origins(x.flow, v, memo) if n.endswith("0"))
            for s, _ in x.calls:
                g = self.own(s.target)
                if self._final(s):
                    continue
                if g is not None and g.lo in self.facts:
                    on[lo].add(g.lo)
                elif self._calls_back(s):
                    on[lo].add(None)
                for j, v in enumerate(s.args[:self._most(s)]):
                    steps(v)
                    gives[lo] += [(n if n == "rsp0" else n[:-1], s, j) for n, _ in _origins(x.flow, v, memo) if n.endswith("0")]

        def does(what: dict, s: Site, j: int) -> bool:
            g = self.own(s.target)
            if g is not None:
                return g.lo not in what or j >= len(self.regs) or self.regs[j] in what[g.lo]
            return self._calls_back(s) and self._some(lo for lo, rs in what.items() if rs)

        ch = True
        while ch:
            ch = False
            for lo, rows in gives.items():
                for r, s, j in rows:
                    for what in (back, kept):
                        if r not in what[lo] and does(what, s, j):
                            what[lo].add(r)
                            ch = True
                if lo not in stray and any(g in stray if g is not None else self._some(stray) for g in on[lo]):
                    stray.add(lo)
                    ch = True
        self._steps = {}
        for lo, rows in gives.items():
            if not self.facts[lo].flow.ex.escaped:
                continue
            got = {s.at for r, s, j in rows if r == "rsp0" and does(back, s, j)}
            if "rsp0" in kept[lo]:
                for s, _ in self.facts[lo].calls:
                    g = self.own(s.target)
                    if self._final(s):
                        continue
                    if g.lo in stray if g is not None else self._calls_back(s) and self._some(stray):
                        got.add(s.at)
            if got:
                self._steps[lo] = frozenset(got)
        return self._steps

    @staticmethod
    def _words(x: Facts) -> int:
        """How many arguments what x reads on the stack makes, when it reads them one by one: a structure
        passed whole is there too, whatever is in the registers."""
        return 0 if any(o % 8 or not 0 < k <= 8 for o, k in x.onstack) else max((o // 8 + 1 for o, _ in x.onstack), default=0)

    def counted(self, x: Facts) -> bool:
        """Does x read arguments on the stack that can be numbered after those in registers?"""
        return (self.nargs.get(x.body.f.lo) or 0) > len(self.regs)

    # ---------------------------------------------------------------- how much of an argument is looked at
    def needs(self, x: Facts) -> dict[str, int]:
        """Which bits of each name anything a function does depends on."""
        lo = x.body.f.lo
        if lo not in self._needs:
            self._needs[lo] = {}  # one that calls itself adds nothing by that
            vs = []
            for m in x.mem:
                vs += [m.addr] + ([m.value if isinstance(m.value, X) else m.value[2]] if m.value is not None else [])
            vs += [v for _, v, _ in x.rets]
            vs += [c.value if isinstance(c, In) else c for c, _ in x.flow.edge.values()]
            for c, _ in x.calls:
                vs += self._passed(c) + c.stack + ([c.through] if c.through is not None else [])
            self._needs[lo] = demand(x.flow, vs)
        return self._needs[lo]

    def _passed(self, c: Site) -> list[X]:
        """A call's arguments, each cut to 4 bytes when the function called looks at no more."""
        n = self.takes(c)[0] or 0
        g = self.own(c.target)
        x = self.facts.get(g.lo) if g is not None else None
        bits = self.needs(x) if x is not None else {}
        ints = INTS.get(libsigs.bare(c.name), ()) if g is None and c.name else ()
        return [sx.trunc(v, 32) if j in ints or x is not None and j < len(self.regs) and bits.get(self.regs[j] + "0", 0).bit_length() <= 32
                else v for j, v in enumerate(c.args[:n])]

    # ---------------------------------------------------------------- what may change a variable
    def fixed_data(self, a: int) -> bool:
        """Is a an address nothing writes once the program runs?"""
        sec = self.b.section_for(a)
        return sec is not None and ("w" not in (sec.flags or "").lower() or sec.name in (".got", ".data.rel.ro"))

    def touched(self, lo: int) -> tuple[frozenset[tuple[int, int]], bool] | None:
        """((address, bytes) of the variables a function and what it calls may write, whether it may write through
        a pointer); None when it may write anything."""
        if lo not in self._touched:
            seen, todo, at, far = {lo}, [lo], set(), False
            while todo:
                x = self.facts.get(todo.pop())
                if x is None or x.kernel or x.hidden or x.body.lost or len(seen) > 100:
                    self._touched[lo] = None
                    return None
                for m in x.mem:
                    if m.write:
                        a, f = _places(x, m.addr, m.size)
                        at |= a
                        far |= f
                for site, _ in x.calls:
                    g = self.own(site.target)
                    if g is not None:
                        if g.lo not in seen:
                            seen.add(g.lo)
                            todo.append(g.lo)
                    elif site.name is None:
                        self._touched[lo] = None
                        return None
                    elif libsigs.bare(site.name) not in libsigs.ONLY_READS:
                        for v in site.args[:self._most(site)]:
                            a, f = _places(x, v, 0)
                            at |= a
                            far |= f
            self._touched[lo] = frozenset(at), far
        return self._touched[lo]

    def _most(self, site: Site) -> int:
        n, sure = self.takes(site)
        return n if n is not None and sure else len(self.regs)

    def changes(self, x: Facts) -> list[tuple[int, int, object]]:
        """Each place in a function that may change memory: (address, block, a test of (where, bytes) for whether
        that may be changed there). Said to be apart only when it is known to be."""
        out: list[tuple[int, int, object]] = []

        def store(to: X, k: int):
            sb = stack_base(to)

            def hits(a: X, size: int) -> bool:
                d = sx.apart(a, to)
                if d is not None:
                    return d + (size or 8) > 0 and (k == 0 or d < k)
                mine = stack_base(a)
                if (mine is None) != (sb is None):
                    return False  # its own frame, and somewhere else
                if a.op == "c":
                    at, far = _places(x, to, k)
                    return far or _meets(a.a[0], size, at)
                return True
            return hits

        for m in x.mem:
            if m.write:
                out.append((m.at, m.block, store(m.addr, m.size)))
        out += [(at, blk, store(a, k)) for at, blk, a, k, _ in x.frame]

        def call(c: Site):
            g = self.own(c.target)
            name = libsigs.bare(c.name) if c.name else None

            def hits(a: X, size: int) -> bool:
                if g is not None:
                    got = self.touched(g.lo)
                    if got is None:
                        return True
                    if a.op == "c":
                        return got[1] or _meets(a.a[0], size, got[0])
                    return got[1] or stack_base(a) is None and bool(got[0])
                if name is None:
                    return True
                if a.op == "c" and "@" in (self.b.data_symbols.get(a.a[0]) or ("",))[0]:
                    return True  # the library's own variable: optind
                if name in libsigs.ONLY_READS:
                    return False
                places = [_places(x, v, 0) for v in c.args[:self._most(c)]]
                if a.op == "c":
                    return any(_meets(a.a[0], size, at) for at, _ in places)
                if stack_base(a) is not None:
                    return any(stack_base(v) is not None for v in c.args[:self._most(c)])
                return any(far for _, far in places)
            return hits

        out += [(c.at, blk, call(c)) for c, blk in x.calls if not c.tail]
        return out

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
                if ins.flow == "call" and ins.target is not None and "rax" in self.kept(ins.target):
                    todo.append(ins.end)  # it is still there after that call
                continue
            dec = next(iter(ix.Decoder(64, self.b.read(ins.addr, ins.length), ip=ins.addr)))
            rd = wr = False
            same = _zeroes(dec)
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


def _places(x: Facts, a: X, k: int) -> tuple[set[tuple[int, int]], bool]:
    """(the fixed addresses a write to a may be in, with how many bytes from there on, whether it may be elsewhere)."""
    if a.op == "c":
        return {(a.a[0], k or 4096)}, False
    if a.w < 64 or a.op in ("zext", "sext"):
        return set(), False  # a number, not an address
    r = x.flow.roots(a)
    return {(q[1], 4096) for q in r if q[0] == "const"}, not r or any(q[0] not in ("const", "stack") for q in r)


def _meets(a: int, size: int, at) -> bool:
    return any(b < a + (size or 8) and a < b + k for b, k in at)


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


# these write the low part of op0 and keep the upper: that is no use of what it held
_KEEPS = re.compile(r"v?(movhlps|movlps|movlpd|cvtsi2s[sd]|cvtusi2s[sd]|cvtss2sd|cvtsd2ss|sqrts[sd]|rounds[sd]|rndscales[sd]|rcpss|rsqrtss|movs[sd])$")


def _vector_uses(factory, mn: str, code) -> list[tuple[int, object]]:
    """(xmm register, how it is used) for those an instruction works on."""
    uses = [(_XMM[u.register], u.access) for u in factory.info(code).used_registers() if u.register in _XMM]
    if not _KEEPS.match(mn):
        return uses
    n = code.op_count
    regs = [_XMM.get(code.op_register(k)) if code.op_kind(k) == ix.OpKind.REGISTER else None for k in range(n)]
    kept, rest = (regs[1], [regs[0], *regs[2:]]) if n > 2 and mn[0] == "v" else (regs[0], regs[1:])
    if kept is None or kept in rest[1:] or mn[0] != "v" and kept in rest:
        return uses
    if mn[0] == "v" and n > 2:
        return [(k, how) for k, how in uses if k != kept or how not in (ix.OpAccess.READ, ix.OpAccess.COND_READ)]
    return [(k, ix.OpAccess.WRITE if k == kept else how) for k, how in uses]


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


def _padding(ex: Exec, block, rax: X, regs) -> bool:
    """Whether rax at this block's return is an argument register's value at the entry that a `pop rax` put there:
    the other end of a push made only to keep the stack aligned. `mov rax, rdi; ret` is a result and is not this."""
    if rax.op != "s" or not rax.a[0].endswith("0") or rax.a[0][:-1] not in regs:
        return False
    for ins in reversed(block.insns[:-1]):
        code = ex.fetch(ins.addr)
        if code is None:
            return False
        if code.mnemonic == ix.Mnemonic.POP:
            if code.op0_kind == ix.OpKind.REGISTER and code.op0_register == ix.Register.RAX:
                return True
            continue  # another register restored on the way out
        return False  # anything else before the return: not the bare epilogue
    return False


_SETS = {getattr(ix.Mnemonic, n) for n in dir(ix.Mnemonic) if re.fullmatch("MOV|MOV[SZ]XD?|MOV[DQ]|LEA|CDQE|CWDE|(SET|CMOV)[A-Z]{1,2}", n)}


def _zeroes(code) -> bool:
    """One of the short ways to write 0 or -1 (xor eax, eax; and eax, 0; or eax, -1; sbb eax, eax), which read no register."""
    m = code.mnemonic
    if m in (ix.Mnemonic.XOR, ix.Mnemonic.SUB, ix.Mnemonic.SBB, ix.Mnemonic.PXOR, ix.Mnemonic.XORPS):
        return code.op0_kind == code.op1_kind == ix.OpKind.REGISTER and code.op0_register == code.op1_register
    if m not in (ix.Mnemonic.OR, ix.Mnemonic.AND) or code.op0_kind != ix.OpKind.REGISTER or ix.RegisterExt.size(code.op0_register) < 4:
        return False
    return code.op1_kind in (ix.OpKind.IMMEDIATE8TO32, ix.OpKind.IMMEDIATE8TO64) and code.immediate(1) & 0xFF == (0xFF if m == ix.Mnemonic.OR else 0)


def _origins(flow: Flow, v: X, memo: dict) -> set[tuple[str, bool]]:
    """(name, whether a fixed distance back from it) of the pointers an address may be made from, through joins and
    loops. An index is not one."""
    if v in memo:
        return memo[v]
    out: set[tuple[str, bool]] = set()
    seen: set[tuple[X, bool]] = set()
    todo = [(v, False)]
    while todo:
        x, far = todo.pop()
        if (x, far) in seen or x.w < 64:
            continue
        seen.add((x, far))
        c, terms = sx._lin_parts(x)
        far = far or len(terms) == 1 and sx.signed(c, 64) < 0
        for t, k in terms.items():
            if k != 1:
                continue
            if t.op == "ite":
                todo += [(t.a[1], far), (t.a[2], far)]
            elif t.op == "and":
                todo += [(q, far) for q in t.a if q.op != "c"]
            elif t.op == "s":
                n = t.a[0]
                rows = [y for _, y in flow.meet[n]] if n in flow.meet else flow.prev.get(n)
                if rows is None:
                    out.add((n, far))
                else:
                    todo += [(y, far) for y in rows]
    memo[v] = out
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
    flagged: dict[int, list[X]] = {}  # block -> what the last instruction that set its flags read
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
                    if sb is not None and sb[2] and not p.win and 8 <= sb[1] < 264:
                        x.onstack.add((sb[1] - 8, n))
                if wr:
                    x.mem.append(Mem(ins.addr, a, n, True, value, blk))
            elif wr:
                x.frame.append((ins.addr, blk, a, n, value if isinstance(value, X) else None))
            if sb is not None and wr and isinstance(value, X) and (sb[1] < 0 or sb[0] is not S("rsp0")):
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
            if _padding(ex, bd.blocks[blk], s.regs["rax"], p.regs):
                x.padded.add(ins.addr)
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
        # flags neither this view nor symex can say in terms of what set them: that was read all the same
        if code.condition_code != ix.ConditionCode.NONE or mn in ("adc", "sbb"):
            c = ex.cond(s, sx._CC.get(code.condition_code, "b"))
            if any(n.startswith("?flags") for n in c.syms()):
                pend.extend(flagged.get(blk, ()))
                x.vague |= blk not in flagged
        elif code.rflags_read and code.rflags_read & (ix.RflagsBits.CF | ix.RflagsBits.ZF | ix.RflagsBits.SF | ix.RflagsBits.OF):
            pend.extend(flagged.get(blk, ()))
            x.vague |= blk not in flagged
        if code.rflags_modified:
            flagged[blk] = [s.regs[fam] for k in range(code.op_count) if code.op_kind(k) == ix.OpKind.REGISTER
                            and (fam := sx._REGNAME.get(ix.RegisterExt.full_register(code.op_register(k)))) in s.regs]
        # an instruction symex does not model reads a register: what it holds is used
        if ins.flow == "other" and mn not in _PLAIN and not mn.startswith(("nop", "endbr", "prefetch")):
            for u in factory.info(code).used_registers():
                full = ix.RegisterExt.full_register(u.register)
                fam = sx._REGNAME.get(full)
                if fam in s.regs and u.access not in (ix.OpAccess.WRITE, ix.OpAccess.COND_WRITE, ix.OpAccess.NONE):
                    pend.append(s.regs[fam])
        if ins.flow == "other" and any(code.op_register(k) in _XMM for k in range(code.op_count)):
            wrote = xmm_written.setdefault(blk, set())
            uses = _vector_uses(factory, mn, code)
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
    x.frame = [(at, blk, td(a), n, td(v) if v is not None else None) for at, blk, a, n, v in x.frame]
    x.tests = [(at, td(c), blk) for at, c, blk in x.tests]
    x.rets = [(at, td(v), blk) for at, v, blk in x.rets]
    spills = [(at, td(v)) for at, v in spills]
    x.linked = [v for _, v in spills if stack_base(v) is not None]
    pend = [td(v) for v in pend]
    for c, _ in x.calls:
        c.args = [td(v) for v in c.args]
        c.through = td(c.through) if c.through is not None else None
    for at, site in sorted(ex.sites.items()):
        if at in owner and not any(c.at == at for c, _ in x.calls):
            site.noreturn = site.noreturn or site.target in p.noreturn or at in p.stops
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
    for at, v, _blk in x.rets:
        if at in x.padded:
            continue  # `push rdx ... pop rax; ret` (gcc -Os): nothing was read, and the register is no argument for it
        d = _deps(flow, v, memo)
        from_ = flow.sources(v) if d else None
        if d and from_ is not None and all(y is not S(r + "0") for y in from_ for r in sx.GPR64):
            x.used |= d
        elif d and any(y is not S("rax0") for y in from_ or []):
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
            acc = [how for r, how in _vector_uses(factory, ins.mnemonic, code) if r == k]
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
        bits = {r: self.w.need.get(r + "0", 0).bit_length() for r in regs}
        what = [f"arg{k + 1} ({(sx._subname(regs[k], 32) if 0 < bits[regs[k]] <= 32 else regs[k]) if k < len(regs) else 'on the stack'})"
                for k in range(n)]
        whole = x.onstack and x.variadic is None and not p.win and not p.counted(x)  # a structure passed whole, or arguments not used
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
            if whole:
                top = max(o + (k or 8) for o, k in x.onstack)
                t = (f"takes {n} argument{'s' if n != 1 else ''} in registers and" if n else "takes") + \
                    f" {top} bytes or more on the stack, dword[stack] the first 4: a structure passed whole, or the arguments after {len(regs)} in registers"
            self.known["inputs"] = False
        c.inputs.append(f"{self.f.lo:#x}: {t}" + (": " + ", ".join(what) if what else ""))

    def arguments(self) -> None:
        p, x, c, w = self.p, self.x, self.c, self.w
        told: set[str] = set()  # a test of two arguments is said once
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
                    self.known["inputs"] = False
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
                t = w.cond(w.tested(few if few is not None else cd.a[0] if cd.op == "lnot" else cd, a))
                if t and len(t) < 100 and t not in told:
                    tests.setdefault(t, a)
            told.update(tests)
            for t, a in list(tests.items())[:8]:
                c.inputs.append(f"{a:#x}: tests whether {t}")
            if len(tests) > 8:
                c.inputs.append(f"; and {len(tests) - 8} more tests of arg{k + 1}")
                self.known["inputs"] = False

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
        if len(rows) > 36:
            self.known["inputs"] = False
        for i in range(0, min(len(rows), 36), 6):
            part = rows[i:i + 6]
            self.c.inputs.append(f"{part[0][1]:#x}: reads " + ", ".join(t for t, _ in part)
                                 + (f" and {len(rows) - 36} more variables" if i == 30 and len(rows) > 36 else ""))

    def _constant(self, a: int) -> bool:
        sec = self.p.b.section_for(a)
        return sec is not None and "w" not in (sec.flags or "").lower()

    # ---------------------------------------------------------------- outputs
    def ret_text(self, y: X) -> str | None:
        if y.op == "or" and (low := [c.a[0] for k in y.a if k.op == "and" for c in k.a if c.op == "c" and c.a[0] & 0xFF == 0]):
            y = lowest(y, 16 if low[0] & 0xFFFF == 0 else 8)  # only ax was set, or al
        if y.op == "c":
            v = y.a[0]
            if v in self.w.addrs:
                return self.w.const(v, 64)
            if v >> 32 == 0 or v >> 31 == 0x1FFFFFFFF:  # an int, or a long that an int holds as well
                return self.w.number(v & 0xFFFFFFFF, 32)
            return f"{v:#x}"
        t = self.w.val(y)
        return t if t is None or len(t) <= 110 else None

    # ---------------------------------------------------------------- a result that a loop made
    def _head(self, n: str, k: int | None = None) -> tuple[int, X, X, X, int, int] | None:
        """A meeting at a loop's head that begins as one value and is changed one way each time round: (the head, the
        meeting, what it begins as, what a time round adds, the block it does so by, how many bits count)."""
        r = self.x.flow.rounds(n)
        if r is None:
            return None
        t, first, rows = r
        first, later = list(dict.fromkeys(first)), list(dict.fromkeys(y for _, y in rows))
        if len(first) != 1 or len(later) != 1:
            return None
        m = S(n, later[0].w)
        if first[0].w != m.w:
            return None
        ks = [k or self.w.bits(n, m.w)]
        if ks[0] == 64 and not k and all(v.op == "zext" and v.a[0].w == 32 or v.const is not None and v.const >> 32 == 0 for v in first + later):
            ks.append(32)  # it begins below 2**32 and each time round leaves it there: its low half is all of it
        for k in ks:
            mk = lowest(m, k)
            step = sx.sub(lowest(later[0], k), mk)
            if n not in step.syms():
                return t, mk, lowest(first[0], k), step, rows[0][0], k
        return None

    def _times(self, t: int, conds: list) -> X | None:
        """How often the head of the loop at t was come to, when an equality passed on the way out pins a count of its
        own: after if (v + 4 == arg1 + arg2*4), with v from arg1 in steps of 4, that is arg2 times."""
        for n in sorted(self.x.flow.meet):
            h = self._head(n, 64) if n.endswith(f"~{t:#x}") else None
            if h is None or h[3].op != "c" or h[1].w != 64:
                continue
            _, m, a, step, _, k = h
            c = sx.signed(step.a[0], k)
            e = self.w.pinned(m, conds)
            # the counter wraps round: four steps of 2**62 bring it back to where it began. So the count is known only up to
            # a multiple of 2**64 over the power of two in the step, which no loop runs into unless that power is large
            if e is None or c % (1 << 13) == 0:
                continue
            d0, terms = sx._lin_parts(sx.sub(e, a))  # c*(times - 1)
            parts = [sx.signed(d0, k), *(sx.signed(v, k) for v in terms.values())]
            if any(v % c for v in parts) or not terms and not 0 <= parts[0] // c < 1 << 48:  # it wrapped round to get there
                continue
            return sx._mk_lin((parts[0] // c + 1) & sx.mask(k), {u: (sx.signed(v, k) // c) & sx.mask(k) for u, v in terms.items()}, k)
        return None

    def _tally(self, y: X, conds: list, only: str) -> tuple[str, Tally] | None:
        """A result that is what every time round added up: a sum, a count, or a pointer moved on (only). A time round
        is one arrival at the loop's head. The result holds what the time round in which the loop is left added, or it
        does not: the words say which."""
        w, x = self.w, self.x
        for n in sorted(k for k in y.syms() if k in x.flow.meet):
            h = self._head(n)
            if h is None or y.w < h[5]:
                continue
            t, m, a, step, p, k = h
            last = sx.sub(lowest(y, k), sx.add(m, step)).const == 0
            if not last and sx.sub(lowest(y, k), m).const != 0:
                continue
            if only != ("sum" if step.op != "c" else "count" if a.const is not None else "moved"):
                continue
            times = self._times(t, conds)
            if times is not None and not last:
                times = sx.sub(times, sx.C(1, times.w))
            tn = w.val(times) if times is not None else None
            where = f"the loop at {t:#x}" + ("" if last else " before the last")
            tn = tn if tn and re.fullmatch(r"\w+", tn) else None
            # (what it began as and what is added, as each was then: memory may have changed since)
            # (none: the function begins with the loop, and nothing was read before it)
            ahead = min((b for b, _ in x.flow.meet[n] if b is not None and not x.flow.dominates(t, b)), default=None) if a.const is None else None
            ta = None if a.const == 0 else w.atom(w.then(a, ahead, x.body.blocks[ahead].insns[-1].end) if ahead is not None else a)
            if a.const != 0 and (ta is None or len(ta) > 40):
                continue
            if step.op == "c":
                c = sx.signed(step.a[0], k)
                text = f"{ta or 0}, less {-c}" if c < 0 else f"{ta}, and {c} more" if ta else f"{c}"
                text += f" for each {f'of the {tn} times' if tn else 'time'} round {where}"
            else:
                te = w.atom(w.then(step, p, x.body.blocks[p].insns[-1].end))
                if te is None or len(te) > 80:
                    continue
                text = f"{ta + ' + ' if ta else ''}the sum of {te} over {f'the {tn} times' if tn else 'each time'} round {where}"
            return text, Tally(t, a, step, last, times)
        return None

    def _first(self, y: X, conds: list) -> tuple[str, list, tuple] | None:
        """The first value for which the way out of the loop holds: (words, the conditions passed before the loop, the
        head and the others). Only when there is one way from the loop's head to where it is left: a time round that
        went on then failed one of the conditions on it, so the last one is the first that passed them all."""
        flow, x = self.x.flow, self.x
        mine = [n for n in y.syms() if n in flow.meet and int(n.rsplit("~", 1)[1], 16) in x.body.loop]
        heads = {int(n.rsplit("~", 1)[1], 16) for n in mine if flow.rounds(n)}
        if len(heads) != 1 or heads != {int(n.rsplit("~", 1)[1], 16) for n in mine}:
            return None
        t = heads.pop()
        inside, before = [], []
        for q, at in conds:  # those tested within the loop, and the others
            blk = x.owner.get(at)
            (inside if blk is not None and blk in x.body.loop and flow.dominates(t, blk) else before).append((q, at))
        if any(isinstance(q, X) and q.op == "eq" and any(n.endswith(f"~{t:#x}") and self.w.pinned(S(n, flow.meet[n][0][1].w), [(q, at)]) is not None
                                                         for n in q.syms() if n in flow.meet) for q, at in inside):
            return None  # the loop ran to a bound: what it is left with is the last value, not a first match
        way = flow.straight(t, x.owner[inside[-1][1]]) if inside and not any(isinstance(q, Ways) for q, _ in inside) else None
        if way is None:
            return None
        again, told = flow.round(t), {x.owner[at] for _, at in inside}
        if any(a not in told and any(b != to and b in again for b in x.body.blocks[a].succs) for a, to in zip(way, way[1:])):
            return None  # a time round may have gone on for a test that is not among these
        if not any(q == inside[-1] and b not in again for (a, b), q in flow.edge.items() if a == way[-1]):
            return None  # the loop is not left there: what else was tested is not said
        looked = {k for q, _ in inside for k in self._behind(q.value if isinstance(q, In) else q)}
        if any(n not in looked and ((h := self._head(n)) is None or h[3].op != "c") for n in mine):
            return None  # the largest so far, when the loop ran out: the first time round that ended it, and not a first of its own
        ts = self.w.texts(inside)
        if len(ts) != len({at for _, at in inside}) or sum(map(len, ts)) > 200:
            return None
        return f"the first for which {' and '.join(ts)}", before, (t, inside)

    def _behind(self, v: X) -> set[str]:
        """The names in a value and in the addresses of what it reads."""
        out, todo = set(), list(v.syms())
        while todo:
            n = todo.pop()
            if n not in out:
                out.add(n)
                todo += self.x.flow.ex.loads[n][0].syms() if n in self.x.flow.ex.loads else ()
        return out

    def carried(self, y: X, conds: list) -> tuple[str, list, Tally | None, tuple | None] | None:
        """What a result that a loop made is as a whole, as far as the code proves it: (words, the conditions that are not
        in them, what is added up, what it is the first of). The value itself stands before them."""
        for only in ("sum", "count", "first", "moved"):
            got = self._first(y, conds) if only == "first" else self._tally(y, conds, only)
            if got is None or only == "count" and not got[1].last and self._first(y, conds):
                continue  # the first index that matches says more than how often the loop went round before it
            return (got[0], got[1], None, got[2]) if only == "first" else (got[0], conds, got[1], None)
        return None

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
            c.outputs.append(f"{self.f.lo:#x}: no result in eax is used: {n} eax after it returns" + (
                "; it writes xmm0, where a floating-point result would be" if x.sets_xmm0 else ""))
            return
        rows: dict[str, tuple[int, list[list]]] = {}
        unknown = untouched = 0
        now = self.w.then
        for at, v, blk in x.rets:
            if at in x.padded:
                untouched += 1
                continue
            leaves = x.flow.expand(v, (blk, at))
            if leaves is None:
                unknown += 1
                continue
            for y, path in leaves:
                if y is S("rax0") or y is sx.trunc(S("rax0"), 32):
                    untouched += 1
                    continue
                conds = x.flow.along(path, (blk, at))
                if len(leaves) > 1 and not x.flow.runs(path, conds, (blk, at)):
                    continue
                y = self.w.settled(y, conds)
                z = self.w.pinned(y, conds)
                y = z if z is not None and self.ret_text(z) is not None else y
                t = self.ret_text(now(y, blk, at))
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
                    few = x.flow.member(bit, conds) if now(bit, blk, at) is bit else None
                    said = self.w.cond(few) if few is not None else None
                    t = f"({said})" if said else t
                if t is None:
                    unknown += 1
                    continue
                where, shown, tally, first = path[-1][0] if path else blk, conds, None, None
                if (whole := self.carried(y, conds)) is not None:
                    words, shown, tally, first = whole
                    t = f"{t} ({words})"
                rows.setdefault(t, (where, []))[1].append(shown)
                c.facts.append(Fact(where, "return", f"return {t}", conds, blk, value=y, tally=tally, first=first))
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
            t = ("sets no result in eax; it writes xmm0, where a floating-point result would be" if x.sets_xmm0 else "sets no result") if untouched else "has no way back found" if x.body.lost else "never returns"
            c.never_returns = t == "never returns"
            c.outputs.append(f"{self.f.lo:#x}: {t}")
            return
        verb = "returns" if yes or self._made() else "leaves in eax"
        said = [(t, where, self.w.any_of(ways)) for t, (where, ways) in sorted(rows.items(), key=lambda r: r[1][0])]
        bare = sum(not w for _, _, w in said)
        rest = "" if len(rows) == 1 else " on the other ways" if bare == 1 and not unknown else " on some ways"
        for t, where, w in said[:12]:
            c.outputs.append(f"{where:#x}: {verb} {t}" + (f", only when {w}" if w else rest))
        if len(rows) > 12:
            c.outputs.append(f"; and {len(rows) - 12} more results")
            self.known["outputs"] = False
        if verb != "returns":
            c.outputs.append("; no caller seen reads eax after it: that may be left over and not a result")
        if unknown:
            c.outputs.append(f"; on {unknown} more way{'s' if unknown > 1 else ''} the result is one this view cannot put in words")

    def _made(self) -> bool:
        """Does an instruction put a value into rax that nothing in the function reads? It can only be there for the
        caller: a compiler drops an instruction whose result nobody uses. One that is used here, like the address
        of the variable written to last, may only be left over."""
        x, info = self.x, ix.InstructionInfoFactory()
        gone = {s.at for s, _ in x.calls if s.noreturn}
        rows: dict[int, list] = {}  # block -> what its instructions do to rax, last first: (read, written, by one that is for nothing else)
        for s in x.body.order:
            rows[s] = []
            for ins in reversed(x.body.blocks[s].insns):
                code = x.flow.ex.fetch(ins.addr)
                if ins.flow == "ret":
                    rows[s].append(None)
                elif code is None or ins.flow in ("call", "icall") or ins.flow in ("jump", "cjump") and s in x.body.exits:
                    rows[s].append((ins.addr not in gone, True, False))  # a function that takes any number of arguments reads al
                elif how := {u.access for u in info.info(code).used_registers() if ix.RegisterExt.full_register(u.register) == ix.Register.RAX}:
                    zero = _zeroes(code)
                    rows[s].append((not zero and how != {ix.OpAccess.WRITE}, how != {ix.OpAccess.READ}, zero or code.mnemonic in _SETS))

        def back(s: int, see=None) -> tuple[bool, bool]:
            """At the block's start: may rax still be read here, may it reach a return, before it is written?"""
            ends = [state[t] for t in x.body.blocks[s].succs if t in state]
            used, out = any(u for u, _ in ends), any(o for _, o in ends)
            for r in rows[s]:
                if r is None:
                    used, out = False, True
                    continue
                read, written, only = r
                if see is not None and written and only and out and not used:
                    see.append(s)
                used, out = read or used and not written, out and not written and not read
            return used, out

        state = dict.fromkeys(rows, (False, False))
        ch = True
        while ch:
            ch = False
            for s in reversed(x.body.order):
                new = back(s)
                if new != state[s]:
                    state[s] = new
                    ch = True
        got: list[int] = []
        for s in rows:
            back(s, got)
        return bool(got)

    def places(self, m: Mem) -> dict[X, list] | None:
        """The variables one instruction writes to, each with the conditions of the ways it is that one: clang makes
        `a = 1` and `b = 1` in two branches into one store through a pointer that the branches set, or a cmov does."""
        flow, here = self.x.flow, (m.block, m.at)
        got = flow.expand(m.addr, here, 16) if m.size and not isinstance(m.value, tuple) else None
        out: dict[X, list] = {}
        todo = [(a, path, []) for a, path in got or ()]
        while todo:
            a, path, picked = todo.pop(0)
            if a.op == "ite" and path is not None and len(todo) < 16:
                todo[:0] = [(a.a[1], path, [*picked, (a.a[0], m.at)]), (a.a[2], path, [*picked, (sx.lnot(a.a[0]), m.at)])]
                continue
            if a.op != "c" or path is None or self.w.at(a, m.size) is None:
                return None
            out.setdefault(a, []).append(flow.along(path, here) + picked)
        return out if len(out) > 1 else None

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
            if m.addr.op in ("s", "ite") and (ways := self.places(m)):
                for a, conds in ways.items():
                    t = f"writes {w.at(a, m.size)}"
                    if isinstance(m.value, X) and (q := w.vague(w.then(m.value, m.block, m.at), char=m.value.w == 8)) != "?":
                        t += f" = {q}"
                    for k in conds:
                        self.c.facts.append(Fact(m.at, "write", t, k, m.block, addr=a, way=True, value=m.value if isinstance(m.value, X) else None))
                    rows.append(f"{m.at:#x}: {t}, only when {said}" if (said := w.any_of(conds)) else f"{m.at:#x}: {t}, on some ways")
                continue
            v = m.value if m.value is None or isinstance(m.value, tuple) else w.then(m.value, m.block, m.at)
            if isinstance(v, tuple):
                if mine:
                    continue
                _, mn, by = v
                q = w.val(w.then(by, m.block, m.at))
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
            self.known["outputs"] = False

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
            self.known["effects"] = False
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
        head = [f"; contract of {self.f.name} {parts}, computed from its code, every way through it. argN is its Nth argument, "
                "dword[a] the 4 bytes at address a, old x what x was when it was read, f(x) the result of that call. "
                "A byte or word is unsigned unless it says signed; <u, /u and >>u take 4 or 8 bytes as unsigned.",
                "; \"only when\" lists branch conditions every way to that line has passed, each as it was when it was tested; there may be others"]
        rows = c.inputs + c.names + c.outputs + c.effects
        if len(rows) > MAX_LINES:
            ends = len(c.inputs) + len(c.names), len(c.inputs) + len(c.names) + len(c.outputs), len(rows)
            for k, end in zip(("inputs", "outputs", "effects"), ends, strict=True):
                self.known[k] = self.known[k] and end <= MAX_LINES
            rows = rows[:MAX_LINES] + [f"; and {len(rows) - MAX_LINES} more lines"]
        whole = [k for k in ("inputs", "outputs", "effects") if self.known[k]]
        c.lines = head + rows + (["; nothing is left out of: " + ", ".join(whole)] if whole else [])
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
