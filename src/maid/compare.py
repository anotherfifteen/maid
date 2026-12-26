"""Is a reconstruction the same function? Both are run on the same inputs, and compared bit for bit
(`maid compare`, docs/COMPARE.md).

Running finds differences: an input on which the two return, write or call something else is a proof. Running
alone never shows there are none, so a pair that agrees is also followed as expressions (lockstep.py), and
bitsat.py is asked for an input that takes each way not taken yet. When every way through both has been
taken or shown impossible, on each the results are shown equal for all inputs that take it, and all that
holds again for the reconstruction compiled without optimisation, the pair is "verified by execution". Anything less is reported as what it is: agreement on so many inputs, with the
reasons no mark is given.
"""

from __future__ import annotations

import hashlib
import sys
import time
from collections import Counter, deque
from dataclasses import dataclass, field, replace

import iced_x86 as ix

from . import bitsat, emulate, libcalls, libsigs, lockops, lockstep, rebuilt, resultuse
from . import symex as sx
from .lockstep import ARGS, ERRNO, FRESH, IMAGE, POINTER_CALL, Half, Input, Run, View, World, show
from .symex import C, S, X

VERSION = "1"
SECONDS = 30.0
LATE = 1.5  # seconds for each look at what may be behind a difference, also when there are no others left
MAX_RUNS = 1500
PAGE = 4096
MORE_STACK = 1 << 16  # bytes of stack the reconstruction may use beyond what the original does
STAYS = "keeps inside the block"
FILLS = (0, 1, sx.mask(64), 0xA5A5_A5A5_A5A5_A5A5, 0x41)  # what is read where nothing is, going on past a crash
SAME, OTHER, TRAPS, CUT = "the same", "something else", "nothing C gives a meaning", "not seen in time"  # what it does then
FIRST = 8  # inputs tried before the search starts
LIMITS = emulate.Limits(insns=2_000, write_bytes=1 << 20, depth=24, seconds=5.0)
LONG = emulate.Limits(insns=30_000, write_bytes=1 << 20, depth=24, seconds=8.0)  # for inputs that need it, tried last
DIFFERS, MAY, AGREES, VERIFIED, UNTESTED = "differs", "may differ", "agrees", "verified", "untested"


@dataclass
class Difference:
    what: str  # "returns", "writes ...", "calls ...", "crashes"
    original: str
    rebuilt: str
    inputs: list[tuple[str, int, int]]  # (symbol, value, bits)
    rests_on: list[str] = field(default_factory=list)  # results of imports it needs
    calls: tuple[str, ...] = ()  # the calls that differ
    replaced: str = ""  # a library call compilers put code of their own in place of: the source may be right
    idle: bool = False  # it crashes at an access whose value nothing uses: here too
    undefined: bool = False  # and on every input found to show it the C does what C gives no meaning
    gap: bool = False  # it is in the room a struct has between its fields
    late: bool = False  # there was no time to see whether it is one of these

    @property
    def sure(self) -> bool:
        return not (self.rests_on or self.replaced or self.idle or self.undefined or self.gap or self.late)

    def text(self) -> str:
        given = ", ".join(f"{show(n)} = {_num(v, w)}" for n, v, w in self.inputs[:8]) or "any input"
        more = f" and {len(self.inputs) - 8} more" if len(self.inputs) > 8 else ""
        return f"with {given}{more}: the original {self.original}, the reconstruction {self.rebuilt}"


@dataclass
class Report:
    kind: str
    lo: int
    prototype: str = ""
    difference: Difference | None = None
    why_not: list[str] = field(default_factory=list)  # reasons there is no mark
    runs: int = 0  # inputs both ran on to the end
    ways: int = 0  # different ways through the pair
    crashes: int = 0  # ways on which the original itself crashes: nothing to compare
    seen: int = 0  # branch outcomes of the original seen
    branches: int = 0  # and how many it has
    asked: int = 0
    seconds: float = 0.0
    notes: list[str] = field(default_factory=list)
    compiler: str = ""
    unsettled: bool = False  # the solver ran out of time or could not follow a product
    narrow: bool = False  # an argument is smaller than its register
    undefined: int = 0  # ways on which the C does what C gives no meaning, when those are left out
    given: Input | None = field(default=None, repr=False)  # the input that shows the difference
    late: bool = field(default=False, repr=False)  # time ran out before the input it began with had run

    def as_dict(self) -> dict:
        d = self.difference
        return {"verdict": self.kind, "function": self.lo, "prototype": self.prototype, "why_not": self.why_not, "runs": self.runs,
                "ways": self.ways, "original_crashes": self.crashes, "branch_outcomes_seen": self.seen,
                "branch_outcomes": self.branches, "notes": self.notes, "compiler": self.compiler,
                "difference": d and {"what": d.what, "original": d.original, "reconstruction": d.rebuilt, "rests_on": d.rests_on,
                                     "compilers_replace": d.replaced, "nothing_uses_it": d.idle, "undefined_in_c": d.undefined,
                                     "between_fields": d.gap, "out_of_time": d.late,
                                     "inputs": [{"name": n, "value": v, "bits": w} for n, v, w in d.inputs]}}

    def lines(self) -> list[str]:
        """The record's text; no timing in it, so the same comparison has the same record."""
        who = f"{self.lo:#x}: sub_{self.lo:x} against `{self.prototype}`"
        ran = f"{self.lo:#x}: ran both on {self.runs} input{'s' * (self.runs != 1)}, {self.ways} way{'s' * (self.ways != 1)} through the pair"
        if self.branches:
            ran += f", {self.seen} of the original's {self.branches} branch outcomes"
            if self.kind == VERIFIED and self.seen < self.branches:
                ran += " (no input reaches the others)"
        out = {
            VERIFIED: [f"{who}: verified by execution: the same {'' if self.prototype.startswith('void ') and '*' not in self.prototype.split('(')[0] else 'result, '}"
                       "writes and calls for every input"],
            DIFFERS: [f"{who}: differs", f"{self.lo:#x}: {self.difference and self.difference.text()}"],
            MAY: [f"{who}: may differ", f"{self.lo:#x}: {self.difference and self.difference.text()}"],
            AGREES: [f"{who}: no difference found, not verified"],
            UNTESTED: [f"{who}: not compared"]}[self.kind]
        if self.kind == MAY and self.difference.rests_on:
            out.append("; this needs " + " and ".join(show(n) for n in self.difference.rests_on) + " to be a value it may never be")
        if self.kind == MAY and self.difference.idle:
            out.append("; nothing was seen to use what the reconstruction reads or writes there, and a compiler can leave such an access out, so "
                       "the source may still be right")
        if self.kind == MAY and self.difference.undefined:
            out.append("; on this input the C does something whose meaning C leaves open, such as going past the largest int. Compilers may "
                       "do anything there, so the source may still be right")
        if self.kind == MAY and self.difference.gap:
            out.append("; that place lies between the fields of a struct. C says nothing of what is there, so the source may still be right")
        if self.kind == MAY and self.difference.late:
            out.append("; time ran out before it was seen whether a compiler may be behind this. More of it may tell (--seconds)")
        if self.kind == MAY and self.difference.replaced:
            out.append(f"; compilers put code of their own in place of a call to {self.difference.replaced}, or leave it out, so the "
                       "source may still be right")
        out.append(ran)
        out += [f"; not verified: {w}" for w in self.why_not[:6]]
        out += [f"; {n}" for n in self.notes]
        return out


def _num(v: int, w: int) -> str:
    if w == 1:
        return str(v)
    s = sx.signed(v, w)
    return str(s) if abs(s) < 1 << 16 else hex(v)


_END = object()  # where a way through ends


class _Node:
    """A point where the way depends on the input, and the ways taken from it."""
    __slots__ = ("kind", "what", "kids", "closed")

    def __init__(self, kind: str, what: X):
        self.kind, self.what = kind, what
        self.kids: dict = {}  # value -> the next node, or _END
        self.closed = False


class Comparison:
    def __init__(self, binary, lo: int, hi: int, re: rebuilt.Rebuilt, seconds: float = SECONDS, limits=LIMITS, each: float = 2.0,
                 narrow: bool = True, overlap: bool = True, first: Input | None = None, level: str = ""):
        """narrow: take small arguments to arrive widened, as compilers have it. overlap: ask whether objects
        that overlap could tell the two apart. first: the reconstruction stops itself where C gives what it does no
        meaning (rebuilt.TRAPS); leave such ways out, and go on only when this input takes one."""
        self.b, self.lo, self.hi, self.re = binary, lo, hi, re
        self.overlap = overlap
        self.lost: set[str] = set()  # blocks that nothing points to any more when both are done
        self.by_text = False  # _same went by the text at an address, not by the address
        self.limits = limits
        self.seconds = seconds
        # Where the system would put the program and its libraries. It hangs on the source, so that the source cannot know it.
        told = f"{getattr(binary, 'sha256', '')} {lo} {level} {first is None} {narrow} {re.compiler} ".encode() + re.source
        self.view = View(binary, re, int.from_bytes(hashlib.sha256(told).digest()[:8], "little"))
        self.first = first and self.view.brought(first)
        self.pointers: set[str] = set(self.first.pointers) if self.first else set()
        self.terms: dict = {}
        self.stacked = 0  # how many arguments are on the stack
        self.params, self.assume = self._signature()
        self.narrow = bool(self.assume)  # some argument is smaller than its register
        if not narrow:
            self.assume = []
        self.asker = bitsat.Asker(each)
        self.root: list = [None]  # the first node or, when nothing depends on the input, _END
        self.todo: deque = deque()
        self.why: dict[str, None] = {}
        self.long: list[Input] = []  # inputs that ran into the first limit
        self.waiting: list = []  # and the points of the tree they were meant for
        self.deadline = float("inf")
        self.owed: list = []  # ways whose results are still to be shown equal on every input
        self.luck: list = []  # the same of the last run that went on past a crash
        self.put_off = False  # the last input was not run to its end
        self.may: Difference | None = None
        self.seen: set = set()
        self.report = Report(AGREES, lo, prototype(re), compiler=re.compiler)
        self.extra = self._constants()
        self.dropped = self._asks((self.lo, self.hi)) < self._asks(*((s.addr, s.end) for s in self.re.sections if s.exec))

    # ------------------------------------------------------------------ what the source says
    def _signature(self) -> tuple[list[str], list]:
        """The registers the reconstruction is given its arguments in; and what every caller makes true of
        narrow ones, in a register or on the stack: a compiler may count on a char having been widened to an int."""
        regs, narrow, ints, floats = [], [], list(lockstep.SYSV), 0
        for p in self.re.params:
            if p.kind == "struct":
                raise rebuilt.Rejected("a struct passed by value is not modelled: pass its fields or a pointer")
            if p.kind == "float" and floats < 8:
                regs.append(f"xmm{floats}")
                floats += 1
                continue
            if p.kind == "float" or not ints:
                self.stacked += 1
                name = f"[{ARGS}{8 * self.stacked:+#x}]8"
            else:
                r = ints.pop(0)
                regs.append(r)
                name = r + "0"
                if p.kind == "pointer":
                    self.pointers.add(name)
            if p.size < 4 and p.kind != "float":
                narrow.append((name, p.size * 8, p.kind))
        if self.re.variadic:
            raise rebuilt.Rejected("a function with a variable number of arguments is not modelled")
        if self.re.result is not None and self.re.result.kind == "struct":
            raise rebuilt.Rejected("a struct returned by value is not modelled")
        return regs, narrow

    def _constants(self) -> tuple[int, ...]:
        """Numbers either function compares with, and their neighbours: where behaviour tends to change."""
        out: set[int] = set()
        for lo, hi in ((self.lo, self.hi), *((s.addr, s.end) for s in self.re.sections if s.exec)):
            for ins in ix.Decoder(64, self.view.read(lo + self.view.up, min(hi - lo, 1 << 14)), ip=lo):
                for i in range(ins.op_count):
                    if ins.op_kind(i) in sx._IMM:
                        v = sx.signed(ins.immediate(i), 64)
                        out.update((v - 1, v, v + 1))
        return tuple(sorted(out)[:400])

    def _asks(self, *parts: tuple[int, int]) -> int:
        """In how many places this code asks for memory. A compiler may leave a call to malloc out, with the one to free, when the
        program only writes to what it gives: the next one is then counted as the first."""
        out = 0
        for lo, hi in parts:
            for ins in ix.Decoder(64, self.view.read(lo + self.view.up, hi - lo), ip=lo + self.view.up):
                if ins.flow_control in (ix.FlowControl.CALL, ix.FlowControl.UNCONDITIONAL_BRANCH):
                    out += self.view.import_at(ins.near_branch_target) in lockstep.BLOCKS
                elif ins.flow_control in (ix.FlowControl.INDIRECT_CALL, ix.FlowControl.INDIRECT_BRANCH) and ins.is_ip_rel_memory_operand:
                    out += self.view.got.get(ins.ip_rel_memory_address) in lockstep.BLOCKS
        return out

    # ------------------------------------------------------------------ one input
    def pair(self, given: Input):
        """Both sides on one input: (world, original, reconstruction or None)."""
        up = self.view.up
        for _ in range(24):
            left = self.deadline - time.monotonic()
            if left <= 0:
                raise emulate.Stop("time ran out before every question was answered")
            limits = replace(self.limits, seconds=min(self.limits.seconds, left))
            w = World(given, self.pointers, self.terms, self.first is not None)
            w.placed = {n: w.nice(n) for n in self.pointers}
            for name, bits, kind in self.assume:
                self._widened(w, name, bits, kind)
            try:
                a = Run(self.view, w, None, limits, (self.lo + up, self.hi + up)).go(self.lo + up)
                b = Run(self.view, w, self.params, limits, (self.lo + up, self.hi + up), self.re.entry + up).go(self.re.entry + up) if a.how in ("returned", "ended") else None
                return w, a, b
            except lockstep.Discover as d:
                if d.name in self.pointers:
                    raise AssertionError(f"{d.name} discovered twice") from None
                self.pointers.add(d.name)
                given = _without(given, d.name)
        raise emulate.Stop("too many pointers to follow")

    @staticmethod
    def _widened(w: World, name: str, bits: int, kind: str) -> None:
        if name.startswith("["):
            w.cell(ARGS, int(name[len(ARGS) + 1:-2], 16), 8)
        x = w.symbol(name, 64)
        low = sx.trunc(x, 32)
        if kind == "bool":
            c = lockstep.lt(low, C(2, 32), False)
        else:
            c = sx.cmp("eq", low, sx.ext("sext" if kind == "signed" else "zext", sx.trunc(x, bits), 32))
        if not w.ev(c):
            v = w.values.pop(name)[0]
            v = v & 1 if kind == "bool" else sx.signed(v, bits) if kind == "signed" else v & sx.mask(bits)
            w.input.chosen[name] = v & sx.mask(32)
            w.env.memo.clear()
            w.symbol(name, 64)
        w.path.append(lockstep.Choice("if", c, 1, 0, True, "narrow arguments arrive widened"))
        w.holds.add(c)

    # ------------------------------------------------------------------ comparing
    def judge(self, w: World, a, b, past: bool = False) -> tuple[Difference | None, list]:
        """(a difference seen on this input, pairs of expressions still to be shown equal). past: what went on past a
        crash is looked at, for _idle."""
        same: list[tuple[X, X, str]] = []
        found: list[Difference] = []

        def first() -> Difference | None:
            """The first that proves something. After a call the compiler may have put there, everything may be another."""
            until = next((k for k, d in enumerate(found) if d.replaced), len(found))
            return next((d for d in found[:until] if d.sure), found[0] if found else None)

        def differ(what: str, one: str, two: str, *xs: X, path=None, calls=(), replaced="", gap=False) -> None:
            path = [c for c in (w.path if path is None else path) if not c.assumed]
            names = w.syms(*(c.what for c in path), *xs)
            if w.unsure:
                w.block(f"a difference was seen, but {next(iter(w.unsure))}")
                return
            if names & w.nan:
                w.block("a difference was seen on a result that is not a number")
                return
            if self.dropped and not replaced and any(n.startswith("ret") and n.split(":")[-1] in lockstep.BLOCKS for n in names):
                replaced = "malloc"
            doubt = self._needed(w, libcalls.doubtful(w, max(a.events, b.events, key=len), names, self.view), xs, path)
            found.append(Difference(what, one, two, self._inputs(w, xs, path), doubt, calls, replaced, undefined=a.nothing or b.nothing, gap=gap))

        def check(x: X, y: X, what: str, sure: bool = True, say=None, path=None, **more) -> None:
            if x.w != y.w:
                raise AssertionError(what)
            self.by_text = False
            if self._same(x, y):
                if self.by_text:
                    w.block(f"{what} the address of a constant text. The text is the same up to its end; what follows it was not compared")
                return
            names = w.syms(x, y)
            if "rsp0" in names:
                w.block(f"{what} the address of a local variable")
                return
            p, q = w.ev(x), w.ev(y)
            never = sorted(n for n in names if n.startswith("?!"))
            if p != q:
                if never:
                    w.block(f"{what} {never[0][2:].split('#')[0]}")
                elif x.w == 64 and self.view.same_place(p, q) is not False:
                    w.block(f"{what} the address of something the reconstruction defines itself")
                elif sure:
                    tell = say or (lambda k: f"{what} {self._tell(k, x.w)}")
                    differ(what, tell(p), tell(q), x, y, path=path, **more)
                elif not past:  # (it proves nothing)
                    w.block(f"{what} something else on some input")
                return
            blind = sorted(n for n in names if n.startswith("?"))
            if past and blind and not any(w.syms(S(n, 64)) & {*blind} for n in names if n.startswith("~")) and not self._matters(w, blind, [x, y], ()):
                return  # whatever is read where nothing is, the two come to the same
            if blind:
                w.block(f"{what} {blind[0].lstrip('?!').split('#')[0]}")
            else:
                same.append((x, y, what))

        if b.how == "faulted":
            differ("crashes", "comes back" if a.how == "returned" else "ends the program", f"crashes ({b.why})")
            if found and not past:
                how = self._idle(w, a, b)
                found[0].idle, found[0].late, found[0].undefined = how == SAME, how == CUT, how == TRAPS
            return first(), same
        self.lost = self._lost(w, a) & self._lost(w, b)
        if not self._calls(w, a, b, check, differ) or any(d.sure or d.replaced for d in found):
            return first(), same
        if a.how != b.how:
            differ("comes back", *("comes back" if s.how == "returned" else "ends the program" for s in (a, b)))
        elif a.how == "returned":
            self._result(w, a, b, check)
            self._memory(w, a.writes, b.writes, check, "writes")
        return first(), same

    def _idle(self, w: World, a, b) -> str:
        """Whether the reconstruction does the same as the original but for the crash: nothing uses what it reads there, or it writes to
        a block that is given back, and compilers leave such an access out or in as they like."""
        until, todo, tried, seen = max(self.deadline, time.monotonic() + LATE), list(FILLS), set(), set()
        was, self.asker.deadline, self.luck = self.asker.deadline, until, []
        try:
            while todo and len(tried) < 12:
                fill, known, ways = todo.pop(0), len(w.why_not), len(w.path)
                if fill in tried:
                    continue
                tried.add(fill)
                how = self._past(w, a, b, until, fill)
                if how in (OTHER, CUT) or len(tried) == 1 and len(w.why_not) == known:
                    return how
                seen.add(how)
                # a branch hangs on what is read there: the same with what takes the other one?
                todo = [v for c in w.path[ways:] if c.kind == "if" for v in self._turns(w, c)] + todo
            return TRAPS if TRAPS in seen else SAME
        except (emulate.Stop, lockstep.Discover):
            return OTHER
        finally:
            self.asker.deadline = was

    def _turns(self, w: World, c) -> list[int]:
        """What read where nothing is would turn this branch, everything else being as it was."""
        leaves = {x for x in sx._walk(c.what) if x.op == "s"}
        blind = [x for x in leaves if lockstep.BLIND in x.a[0] or lockstep.UNREAD in x.a[0]]
        if not blind:
            return []
        try:
            got = self.asker.ask([sx.lnot(c.what) if c.value else c.what, *(sx.cmp("eq", x, C(w.ev(x), x.w)) for x in leaves if x not in blind)], seconds=1)
        except bitsat.Unknown:
            return []
        return sorted({got.get(x.a[0], 0) for x in blind}) if got else []

    def _past(self, w: World, a, b, until: float, fill: int) -> str:
        """What the reconstruction does beside the original when it goes on past the crash and reads this number there."""
        skip, up, limits = set(), self.view.up, self.limits
        for _ in range(8):
            if b.within:
                skip.add(b.within)
            left = until - time.monotonic()
            if left <= 0:
                return CUT
            run = Run(self.view, w, self.params, replace(limits, seconds=min(limits.seconds, left)), (self.lo + up, self.hi + up), self.re.entry + up)
            run.past, run.skip, run.fill = True, skip, fill
            b = run.go(self.re.entry + up)
            if b.long and b.steps < limits.insns:
                return CUT  # the clock stopped it, and not how far it ran
            if b.long and limits.insns < LONG.insns:
                limits = LONG
                continue
            if b.trapped and self.first is not None:
                return TRAPS
            if not b.within:
                gone = self._lost(w, b).union(*(w.syms(e.args[0]) for e in b.events if e.name == "free"))
                if not all(names & gone for names in b.astray):
                    return OTHER  # no compiler leaves out a write that others can see
                known = len(w.why_not)
                d, same = self.judge(w, a, b, True)
                self.luck += same
                return SAME if (not d.sure if d else b.how == a.how and len(w.why_not) == known) else OTHER
        return OTHER

    def _lost(self, w: World, s) -> set[str]:
        """The blocks one side got from malloc and its like that nothing points to when it is done, but others such, and that
        no call was given: what is in them no longer matters, and compilers leave out what stores to them."""
        out = {o for o in w.places if o.startswith("ret") and o.split(":")[-1] in lockstep.BLOCKS}
        if out:
            inside: dict[str, set[X]] = {o: set() for o in out}  # what is stored in those blocks counts once one is found to matter
            held: set[X] = set()

            def stores(part: dict) -> None:
                for o, v in part.items():
                    inside.get(o, held).update(x for x, _ in v.values())

            stores(s.writes)
            for e in s.events:
                held.update(e.args, *e.rest)
                if e.name not in lockstep.SCALAR and e.name not in lockstep.FLOATS:  # it may look at all that was written by then
                    stores(e.stores)
                if any("rsp0" in w.syms(x) for x in e.args):
                    held.update(x for x, _ in e.frame.values())
            if self.re.result is not None:
                held |= {s.result, s.xmm0}
            seen, todo = set(), [x for x in held if x is not None]
            while todo:  # one bit of a pointer, such as whether it is NULL, does not hold on to the block
                x = todo.pop()
                if x.w == 1 or x in seen:
                    continue
                seen.add(x)
                if x.op == "s":
                    for o in out & w.syms(x):
                        out.discard(o)
                        todo += inside[o]
                todo += _parts(x)
        return out

    def _inputs(self, w: World, xs, path) -> list[tuple[str, int, int]]:
        """What the input has to hold for the difference: arguments first, then memory."""
        used = w.syms(*(c.what for c in path), *xs)
        deep = used - w.syms().union(*(x.syms() for x in xs), *(c.what.syms() for c in path))  # inside a term: kept as they are
        params = {r + "0" for r in self.params}
        names = [n for n in w.values if n in used or n in params]

        def rank(n: str):
            return (n not in params, lockstep.SYSV.index(n[:-1]) if n[:-1] in lockstep.SYSV else 9, len(n), n)
        out = []
        for n in sorted(names, key=rank):
            if n in lockstep.ENTRY and n not in params and n not in deep and not self._matters(w, [n], xs, path):
                continue  # it is in the code, and changes nothing here
            if n in self.pointers and w.values[n][0] == w.nice(n):
                continue  # any place will do
            if n.startswith("xmm") and n not in used:
                continue
            v, bits = w.values[n]
            p = self._param(n)
            if p is not None and p.kind != "pointer":
                bits = max(8, 8 * p.size)
                v &= sx.mask(bits)
            elif n.startswith("ret") and n.split(":")[-1] in lockstep.INT_RESULT:
                bits, v = 32, v & sx.mask(32)
            out.append((n, v, bits))
        return out

    def _tell(self, k: int, w: int) -> str:
        """A value, or the text it is the address of."""
        text = self.view.text(k) if w == 64 and k >= lockstep.LOWEST else None
        return repr(text.decode()) if text and text.isascii() and text.translate(None, b"\t\n\r").decode().isprintable() else _num(k, w)

    def _needed(self, w: World, names: list[str], xs, path) -> list[str]:
        """Those of these inputs that the difference would not be there without."""
        deep = w.syms(*xs, *(c.what for c in path)) - frozenset().union(*(x.syms() for x in (*xs, *(c.what for c in path))))
        idle = [n for n in names if n in w.values and n not in deep and not self._matters(w, [n], xs, path)]
        return names if self._matters(w, idle, xs, path) else [n for n in names if n not in idle]

    def _matters(self, w: World, names: list[str], xs, path) -> bool:
        """Whether other values of these inputs could change what was seen."""
        was = [w.ev(x) for x in xs]
        now = {n: w.values.get(n) or (w.env.fixed[n], 64) for n in names}
        flip = [0x5A5A_5A5A_5A5A_5A5A, 1 << 31, 1 << 63]
        near = sorted({v for v, _ in w.values.values()} | {v & sx.mask(64) for v in self.extra[:60]} | {0, 1, sx.mask(64)})[:200]  # what it is compared with, too
        for k in range(len(flip) + len(near)):
            env = sx.Env(0)
            env.fixed = {**w.env.fixed, **{n: (v ^ flip[k] if k < len(flip) else near[k - len(flip)]) & sx.mask(bits) for n, (v, bits) in now.items()}}
            if [sx.ev(x, env) for x in xs] != was or not all(sx.ev(c.held, env) for c in path):
                return True
        return False

    def _param(self, name: str):
        ints = [p for p in self.re.params if p.kind != "float"]
        k = lockstep.SYSV.index(name[:-1]) if name[:-1] in lockstep.SYSV else 99
        return ints[k] if k < len(ints) else None

    def _result(self, w: World, a, b, check) -> None:
        t = self.re.result
        if t is None:
            return
        if t.kind == "float":
            if t.size not in (4, 8):
                w.block(f"it returns a {t.size}-byte floating-point number, which maid does not follow")
                return
            x, y = (sx.trunc(s.xmm0, 8 * t.size) for s in (a, b))
            check(x, y, "returns", say=lambda k: f"returns {emulate.Machine._d(k) if t.size == 8 else lockops._f32(k)!r}")
            return
        check(*(sx.trunc(s.result, 8 * t.size) for s in (a, b)), "returns")

    def _same(self, x: X, y: X, tried: dict | None = None) -> bool:
        """The same expression, but for where the compiler put its copies of the program's string constants."""
        if x is y:
            return True
        tried = {} if tried is None else tried
        if (x, y) not in tried:
            tried[x, y] = False if len(tried) > 5000 else self._alike(x, y, tried)
        return tried[x, y]

    def _alike(self, x: X, y: X, tried: dict) -> bool:
        if x.w != 64 or x.op != y.op:
            return False
        if x.op == "c":
            same = self.view.same_place(x.a[0], y.a[0]) is True
            self.by_text |= same and self.view.import_at(x.a[0]) is None
            return same
        if x.op != "ite":
            return False
        (c, a, b), (d, p, q) = x.a, y.a
        if c is sx.lnot(d):
            c, p, q = d, q, p
        return c is d and self._same(a, p, tried) and self._same(b, q, tried)

    def _memory(self, w: World, one: dict, two: dict, check, what: str, sure: bool = True) -> None:
        for obj in sorted((set(one) | set(two)) - self.lost):
            if time.monotonic() > self.deadline:
                raise emulate.Stop("time ran out before every question was answered")
            p, q, cells = one.get(obj, {}), two.get(obj, {}), w.cells.setdefault(obj, {})
            offs = sorted(set(p) | set(q))
            for k in offs:
                if (k not in p or k not in q) and k not in cells:  # changed on one side only, and never read there
                    w.cell(obj, k, 1)
            i = 0
            while i < len(offs):
                n, gap = 1, self._gap(p, q, offs[i])
                while n < 8 and i + n < len(offs) and offs[i + n] == offs[i] + n and (offs[i] + n) % 8 and self._gap(p, q, offs[i + n]) == gap:
                    n += 1
                while n & (n - 1):
                    n -= 1
                at = range(offs[i], offs[i] + n)
                x, y = (Half.join([s.get(k) or cells[k] for k in at]) for s in (p, q))
                place = f"{at[0]:#x}" if obj == IMAGE else f"{show(obj)}{f'{at[0]:+#x}' if at[0] else ''}"
                check(x, y, what, sure, lambda k, n=n, place=place: f"leaves {self._tell(k, 8 * n)} in the {n} byte{'s' * (n > 1)} at {place}",
                      **{"gap": True} if gap else {})
                i += n

    def _gap(self, one: dict, two: dict, k: int) -> bool:
        """Whether one side wrote nothing at k and the other a zero, and by a struct of the source k may be between two of its fields.
        What clears a field does so to the bytes behind it with one wide write: a compiler writes none of those by itself."""
        if (k in one) == (k in two) or (one.get(k) or two[k])[0].w == 8:
            return False
        x = Half.byte(one.get(k) or two[k])
        return x.op == "c" and not x.a[0] and any(k + d in two for d in self.re.gaps)

    def _calls(self, w: World, a, b, check, differ) -> bool:
        """The calls that leave the program: the same ones, in the same order, given the same. False when they are not the
        same ones, so that nothing after them can be compared."""
        def before(*events):  # the part of the way that led to them
            return w.path[:a.since] + [c for e in events for c in w.path[e.since:e.until]]

        further = Counter(e.name for e in b.events) - Counter(e.name for e in a.events)
        others = next((n for e in b.events if e.name in further and (n := libcalls.compilers_doing(e))), "")

        def plain(side) -> int:  # the calls of that name which a compiler does not leave out
            return sum(e.name == others and not libcalls.compilers_doing(e) for e in side.events)

        done: list = []
        for p, q in zip(a.events, b.events):
            path = before(p, q)
            # the program may have had this call too, or this one instead of another of the same kind
            left_out = libcalls.compilers_doing(q) and (others if q.name not in further else q.name)
            more = {"calls": (p.name, q.name), "replaced": left_out} if left_out else {}
            if p.name != q.name:
                x, y = (libcalls.printed(e, self.view) for e in (p, q))
                into = [self._stream(t[0]) for t in (x, y)] if x and y else []
                if x is None or y is None or x[1] != y[1] or x[0] != y[0] and (None in into or into[0].op == into[1].op == "s"):
                    differ("calls", f"calls {libcalls.say(p, self.view)}", f"calls {libcalls.say(q, self.view)} there", path=path,
                           calls=(p.name, q.name), replaced=libcalls.compilers_doing(q) or self._folded(w, b, len(done), p.name))
                    return False
                if x[0] != y[0]:
                    check(*into, "prints to", path=path)
                if x[1] in ("string", "line") and "printf" in p.name and "printf" not in q.name:
                    none = lockops.eq(x[2], C(0, 64))
                    if w.ev(none):
                        w.block(f"{p.name} prints (null) for a pointer that is NULL, and {q.name} does not take one")
                    else:
                        check(none, C(0, 1), f"gives {p.name} a pointer that may be NULL, which {q.name} does not take:", False, path=path)
                if isinstance(x[2], bytes):
                    if x[2] != y[2]:
                        differ("prints", f"prints {x[2]!r}", f"prints {y[2]!r}", path=path)
                        return False
                else:
                    check(x[2], y[2], "prints", path=path)
                self._memory(w, p.stores, q.stores, check, f"by the time it calls {p.name} has written", False)
                continue
            if p.name == POINTER_CALL:
                check(p.args[0], q.args[0], "calls through a pointer to", path=path)
            if p.binary != q.binary:
                w.block(f"{'the original' if p.binary else 'the reconstruction'} calls __isoc23_{p.name}, which reads 0b10 as 2, and the other plain {p.name}, which does not")
            for k, (x, y) in enumerate(zip(p.args, q.args) if p.name != POINTER_CALL else ()):
                if libcalls.same_constant(p, k, x, y, self.view):
                    if not k and x is not y and p.name in lockstep.INTO_FIRST and self._uses(w, a, b, len(done) + 1, p.name):
                        w.block(f"it uses the place that {p.name} finds in a constant text. The text is the same up to its end; what follows it was not compared")
                    continue
                w1 = libcalls.width(p, k, self.view)
                x, y = sx.trunc(x, w1), sx.trunc(y, w1)
                what = f"passes {p.name} as argument {k + 1}"
                if "rsp0" in x.syms() | y.syms():
                    if not libcalls.same_local(w, p, q, k, check):
                        w.block(f"passes {p.name} the address of a local variable")
                    continue
                if w1 == 64 and w.ev(sx.trunc(x, 32)) == w.ev(sx.trunc(y, 32)) and w.ev(x) != w.ev(y):
                    w.block(f"{what} a value whose upper half differs")
                    continue
                check(x, y, what, path=path, **more)
            done.append(q)
            self._further(w, p, q)
            for k, part in p.freed.items():  # the compiler of the program may have left these out, but adds none
                got = q.freed.get(k)
                if got is None or not _one_byte(got, part):
                    w.block("the original writes something else into a block before it gives it to free")
                    break
            if p.name not in lockstep.SCALAR and p.name not in lockstep.FLOATS:
                self._memory(w, p.stores, q.stores, check, f"by the time it calls {p.name} has written", False)
        if len(a.events) != len(b.events):
            i = min(len(a.events), len(b.events))
            differ("calls", *(f"calls {libcalls.say(s.events[i], self.view)}" if len(s.events) > i else "makes no further call" for s in (a, b)),
                   calls=tuple(s.events[i].name for s in (a, b) if len(s.events) > i),
                   replaced=libcalls.compilers_doing(last := b.events[i] if len(b.events) > i else None) or last and last.name == others and plain(b) <= plain(a) and others
                   or self._folded(w, b, i))
            return False
        return True

    def _stream(self, to) -> X | None:
        """The FILE * that printed() says a call prints to."""
        name = next((n for n, s in self.view.standard.items() if s == to), None) if isinstance(to, str) else None
        return S(name, 64) if name else None if isinstance(to, str) else to

    def _uses(self, w: World, a, b, k: int, name: str) -> bool:
        """Whether one side does more with the place that call k gave back than to see whether there is one."""
        given = [x for s in (a, b) for e in s.events for x in (*e.args, *e.rest[0])]
        stored = [x for s in (a, b) for part in s.writes.values() for x, _ in part.values()]
        back = [] if self.re.result is None else [a.result, b.result]
        place = f"ret{k}:{name}" if name in libsigs.INTO_FIRST else f"out{k}:{name}"
        none = {lockops.eq(S(place, 64), C(0, 64)): C(0, 1)}
        return any(place in n for n in {*a.touched, *b.touched, *w.syms(*(sx.subst(x, none) for x in {*given, *stored, *back}))})

    def _folded(self, w: World, b, i: int, there: str = "") -> str:
        """The name of a call of the reconstruction to sin and its like that the program's compiler may have worked out
        itself, joined to another, or left out for want of a use. there: the call the program makes at that point."""
        if i >= len(b.events) or b.events[i].name not in lockstep.FLOATS or there in lockstep.FLOATS:
            return ""
        e, r = b.events[i], f"ret{i + 1}:{b.events[i].name}"
        if there == "sincos" or all(x.op == "c" for x in e.args):
            return e.name
        used = [] if self.re.result is None else [b.xmm0 if self.re.result.kind == "float" else b.result]
        used += [x for part in b.writes.values() for x, _ in part.values()]
        used += [x for k in b.events[i + 1:] for x in (*k.args, *k.rest[0], *k.rest[1])]
        used += [c.what for c in w.path[b.since:]]
        return "" if r in w.syms(*used) else e.name

    @staticmethod
    def _further(w: World, p, q) -> None:
        """Registers that may hold further arguments, of a call whose number of arguments is not known. What
        neither side ever set is not an argument: the compiler sets every one."""
        def unset(x: X) -> bool:
            return any(n.startswith("?!") for n in w.syms(x))

        for one, two in zip(p.rest, q.rest):
            if one and not two:
                w.block(f"how many arguments {p.name} takes here is not known, and the reconstruction passes fewer")
            for x, y in zip(one, two):
                if unset(x) and unset(y):
                    break
                if x is not y:
                    w.block(f"how many arguments {p.name} takes here is not known, and a register that may hold one differs")
                    return
            else:
                if one and one is p.rest[0]:
                    w.block(f"how many arguments {p.name} takes here is not known: there may be more on the stack")

    def _room(self, w: World, a, b, same: list) -> None:
        """What the reconstruction does where nothing on this input tells it from the original, and something in the
        program would: it crashes there, or spoils what others keep in memory."""
        for s, who in ((a, "the original"), (b, "the reconstruction")):
            if s.high > 8 + 8 * self.stacked:
                w.block(f"{who} writes to the stack of its caller, past the arguments the reconstruction is given")
        if a.low - b.low > MORE_STACK:
            w.block("the reconstruction needs far more room on the stack than the original")
        if b.root and ERRNO in b.touched:
            w.block("the reconstruction looks at errno and takes a square root, which other compilers have set errno")
        for o in sorted(b.touched):
            extra = b.touched[o] - a.touched.get(o, set())
            if not extra or o == IMAGE:
                continue
            if a.touched.get(o) and (min(extra) < min(a.touched[o]) - PAGE or max(extra) > max(a.touched[o]) + PAGE):
                w.block(f"the reconstruction uses memory at {show(o)} far from what the original uses there")
            at = f"the reconstruction uses memory at {show(o)}{min(extra):+#x} that the original does not"
            if not self._new(o):
                if self.overlap:
                    w.block(at)
            elif o in b.sizes and min(extra) >= 0:
                inside = lockops.lt(C(max(extra), 64), b.sizes[o], False)
                if not w.ev(inside):
                    w.block(f"the reconstruction goes past the end of {show(o)}")
                elif inside.op != "c":
                    same.append((inside, C(1, 1), STAYS))
            elif o in b.sizes or extra != {0}:
                w.block(at)
        for s in (a, b) if a.events else ():
            for o, k in ((o, k) for o in s.writes for k in s.writes[o]):
                if (v := self.view.copied.get(k & ~7) if o == IMAGE else o[1:] if o[0] == "&" and o != ERRNO else None):
                    w.block(f"it changes {v}, a variable of the C library, which the calls it makes may look at")
                    break
        for o in sorted(set(b.writes) - {IMAGE, ERRNO}):
            extra = set(b.writes[o]) - set(a.writes.get(o, ()))
            if extra and not self._new(o):
                w.block(f"the reconstruction writes to {show(o)}{min(extra):+#x}, and the original does not: that may not be allowed")

    @staticmethod
    def _new(o: str) -> bool:
        """Whether an object is one that a call made."""
        return o.startswith("ret") and o.split(":")[-1] in FRESH

    def _overlap(self, w: World, a, b) -> None:
        """Objects are taken not to overlap. That is safe to leave open only when the two could not tell."""
        if any(o in a.touched or o in b.touched for o in a.streams | b.streams):
            w.block("it looks inside a stream that calls change")
        for k, e in enumerate(a.events, 1):
            if any(f.name in lockstep.CHANGES.get(e.name, ()) for f in a.events[k:]) \
                    and any(f"ret{k}:{e.name}" in o for o in {*a.touched, *b.touched}):
                w.block(f"it looks at what {e.name} pointed it to, which a later call may change")
        if not self.overlap:
            return
        fresh = {o for o in {*w.places, *a.touched, *b.touched} - a.reused - b.reused if self._new(o)}
        one, two = _Use(a.trace, fresh, w.syms), _Use(b.trace, fresh, w.syms)
        objs = (set(a.touched) | set(b.touched)) - (one.alone & two.alone)
        if len(objs) < 2 or not any(t[0] is False and t[1] in objs for s in (a, b) for t in s.trace):
            return
        if not _same_order(one, two):
            w.block("pointers that overlap could tell the two apart")

    def once(self, given: Input, trap: bool = False) -> bool | None:
        """Whether the two are seen to do the same on this one input: with nothing left open where they are compared. trap: whether
        the reconstruction stops itself there. None when time ran out first."""
        self.deadline, self.limits = time.monotonic() + self.seconds, LONG
        old = sys.getrecursionlimit()
        sys.setrecursionlimit(max(old, 40_000))
        try:
            given = self.view.brought(given)
            self.pointers |= given.pointers
            w, a, b = self.pair(given)
            if any(v is not None and not self.view.anywhere(v) for v in (given.values.get(n) for n in self.pointers - given.pointers)):
                return False  # a pointer after all, to a place that says something: what ran was another input
            known = len(w.why_not)
            if any(x is not None and x.long and x.steps < self.limits.insns for x in (a, b)):
                return None
            if trap:
                return b is not None and b.trapped
            return b is not None and "stopped" not in (a.how, b.how) and self.judge(w, a, b)[0] is None and len(w.why_not) == known
        except emulate.Stop:
            return None if time.monotonic() > self.deadline else False
        finally:
            sys.setrecursionlimit(old)

    # ------------------------------------------------------------------ the search
    def _insert(self, w: World, given: Input, whole: bool) -> bool:
        """Add this run's way to the tree of ways. True when it is a new one, run to its end (whole)."""
        at, slot = self.root, 0
        held: list[X] = []
        for c in w.path:
            node = at[slot] if isinstance(at, list) else at.get(slot)
            if not c.assumed:
                if node is None:
                    node = _Node(c.kind, c.what)
                    at[slot] = node
                    self.todo.append((node, tuple(held), given, w))
                elif node is _END or node.what is not c.what or node.kind != c.kind:
                    self.why.setdefault("two runs of the same way differed (a fault in maid)")
                    return False
                at, slot = node.kids, c.value
            held.append(c.held)
        if not whole:
            return False
        node = at[slot] if isinstance(at, list) else at.get(slot)
        if node is None:
            at[slot] = _END
            return True
        if node is not _END:
            self.why.setdefault("two runs of the same way differed (a fault in maid)")
        return False

    def run(self) -> Report:
        rep, t0 = self.report, time.monotonic()
        old = sys.getrecursionlimit()
        sys.setrecursionlimit(max(old, 40_000))
        try:
            with sx.regrouping():
                return self._run(t0)
        finally:
            sys.setrecursionlimit(old)
            rep.seconds = time.monotonic() - t0
            rep.asked = self.asker.asked

    def _run(self, t0: float) -> Report:
        rep, deadline = self.report, t0 + self.seconds
        self.deadline = self.asker.deadline = deadline
        if self.first is not None:
            limits, self.limits = self.limits, LONG  # it may have taken that much to find it
            if self._try(self.first):
                return self._done(DIFFERS)
            self.limits = limits
            if not rep.undefined and not rep.runs:
                rep.late = time.monotonic() > deadline
                return self._done(AGREES)
            rep.undefined = 1  # it stops itself there, or does the same as the original now: the compiler had a choice
        if self._search(deadline):
            return self._done(DIFFERS)
        if self.long and (not rep.runs or not self.why) and self.may is None:
            self.limits = LONG
            for given in self.long:
                if time.monotonic() > deadline:
                    self.why.setdefault("some inputs run for too long")
                    break
                if self._try(given) or self._settle():
                    return self._done(DIFFERS)
            self.todo.extend(self.waiting)
            self.waiting.clear()
            if self._search(deadline, more=False):
                return self._done(DIFFERS)
        elif self.long:
            self.why.setdefault("some inputs run for too long")
        if self.todo or self.waiting:
            self.why.setdefault("not every way through was tried: there are too many, as when a loop runs as often as the input says")
        if self.may is not None:
            rep.difference = self.may
            return self._done(MAY)
        if not rep.runs:
            if rep.crashes and not self.why:
                self.why.setdefault("the original crashes on every input tried")
            return self._done(UNTESTED)
        for n in sorted(self.view.stood_in & libcalls.SIGN_ONLY):
            self.why.setdefault(f"C says only on which side of zero {n}'s answer is, and maid's stand-in gives one number")
        return self._done(AGREES if self.why else VERIFIED)

    def _search(self, deadline: float, more: bool = True) -> bool:
        """Take ways until there are none left, or no time. True for a difference that settles the matter."""
        seed = tries = 0
        while more and seed < FIRST and time.monotonic() < deadline:
            if self._try(Input(seed, extra=self.extra)):
                return True
            seed += 1
        if self._settle():
            return True
        while self.todo and tries < MAX_RUNS and time.monotonic() < deadline:
            node, held, given, w = self.todo.popleft()
            nxt = self._other(node, held, given, w)
            if nxt is None:
                continue
            tries += 1
            before, known = len(node.kids), len(self.pointers)
            if self._try(nxt) or self._settle():
                return True
            if len(node.kids) == before:
                if len(self.pointers) > known:  # what was chosen turned out to be a pointer: ask again, knowing that
                    self.todo.append((node, held, given, w))
                elif self.put_off:
                    self.waiting.append((node, held, given, w))
                elif about := self._partly_known(w, node.what, *held):
                    self.why.setdefault(f"whether some input takes another way depends on {about}")
                elif not self.why:
                    self.why.setdefault("an input chosen for one way took another (a fault in maid)")
                continue
            if node.kind == "pick" or len(node.kids) < 2:
                self.todo.append((node, held, given, w))
            if tries % 8 == 0 and seed < 200:  # a loop's ways never end: keep some inputs that jump about
                if self._try(Input(seed, extra=self.extra)) or self._settle():
                    return True
                seed += 1
        return False

    def _done(self, kind: str) -> Report:
        rep = self.report
        if self.view.stood_in:
            rep.notes.append(f"maid's own plain {', '.join(sorted(self.view.stood_in))} stood in for the library's on both sides")
        rep.kind = kind = MAY if kind == DIFFERS and not rep.difference.sure else kind
        rep.why_not = [] if kind in (VERIFIED, DIFFERS) else [self.view.plain(k) for k in self.why]
        if rep.difference is not None:
            d = rep.difference
            d.original, d.rebuilt = self.view.plain(d.original), self.view.plain(d.rebuilt)
            d.inputs = [(self.view.plain(n), v, w) for n, v, w in d.inputs]
            d.rests_on = [self.view.plain(n) for n in d.rests_on]
        rep.seen = len(self.seen)
        rep.branches = 2 * sum(1 for i in self.b.decode(self.lo, self.hi) if i.flow == "cjump")
        if self.re.result is None:
            rep.notes.append("the reconstruction returns nothing, so what the original leaves in rax was not compared")
        elif self.re.result.kind != "float":
            rep.notes.append(f"compared {8 * self.re.result.size} bits of result")
        if rep.crashes:
            rep.notes.append(f"left out {rep.crashes} way{'s' * (rep.crashes > 1)} on which the original itself crashes")
        if rep.undefined:
            rep.notes.append(f"left out {rep.undefined} way{'s' * (rep.undefined > 1)} on which the C does what C gives no meaning")
        return rep

    def _other(self, node: _Node, held: tuple, given: Input, w: World) -> Input | None:
        """An input that takes a way from this node nobody took yet; None when there is none, or none found."""
        if node.closed or node.kind == "if" and len(node.kids) == 2:
            return None
        if any(n.startswith("?") for n in w.syms(node.what)):
            return None  # said already (World.doubt)
        if node.kind == "if":
            want = [sx.lnot(node.what) if 1 in node.kids else node.what]
        else:
            want = [sx.lnot(sx.cmp("eq", node.what, C(v, node.what.w))) for v in node.kids]
        got = self._ask(want, held, w)
        if got is None:
            node.closed = True
            return None
        if not got:
            return None
        return self._input(w, given, got)

    def _ask(self, want: list[X], held, w: World) -> dict[str, int] | None:
        """bitsat's answer with only the conditions that share an input with the question: the others hold
        already. {} when it could not say."""
        if time.monotonic() > self.deadline:
            self.why.setdefault("time ran out before every question was answered")
            return {}
        need, names, rest = list(want), set().union(*(c.syms() for c in want)), list(held)
        grown = True
        while grown:
            grown = False
            for c in rest[:]:
                if c.syms() & names:
                    need.append(c)
                    names |= c.syms()
                    rest.remove(c)
                    grown = True
        near = {n: self._value(w, n) for n in w.values}
        stay = [n for n in sorted(names & self.pointers) if n in w.values]
        try:
            if stay:
                fixed = [sx.cmp("eq", sx.S(n, 64), C(near[n] if n in w.placed else w.nice(n), 64)) for n in stay]
                got = self.asker.ask(need + fixed, near.get)
                if got is not None:
                    return got or {"": 0}
        except bitsat.Unknown:
            pass
        try:
            got = self.asker.ask(need, near.get)
            return None if got is None else got or {"": 0}
        except bitsat.Unknown as e:
            self.why.setdefault(f"whether some input takes another way is open: {e}")
            self.report.unsettled = True
            return {}

    def _value(self, w: World, n: str) -> int:
        """What a symbol was in w; for a pointer that lay where maid put it, where maid would put it now."""
        v = w.values[n][0]
        return w.nice(n) if n in self.pointers and w.placed.get(n) == v else v

    def _input(self, w: World, given: Input, got: dict[str, int]) -> Input:
        """w's input with the values in got."""
        new = Input(given.seed, None, None, given.extra)
        for n, (_, bits) in w.values.items():
            v = got[n] if n in got else self._value(w, n)
            if n in self.pointers and v == w.nice(n):
                continue
            if n in w.cell_at:
                obj, off, size = w.cell_at[n]
                new.data.update(((obj, off + i), v >> 8 * i & 0xFF) for i in range(size))
            else:
                new.chosen[n] = v
        return new

    def _try(self, given: Input) -> bool:
        """Run the pair on one input and file what it shows. True for a difference that settles the matter."""
        rep, self.put_off = self.report, False
        try:
            w, a, b = self.pair(given)
        except emulate.Stop as e:
            self.put_off = True
            self.why.setdefault(str(e))
            return False
        self.seen |= a.branches
        if (a.long or b is not None and b.long) and self.limits is not LONG:
            self.long.append(given)
            self.put_off = True
            return False
        whole = a.how != "stopped" and (b is None or b.how != "stopped")
        self.put_off = not whole
        fresh = self._insert(w, given, whole)
        if a.how == "faulted":
            rep.crashes += fresh
            for r in w.why_not:  # a crash may rest on something maid does not follow, and the way beside it too
                self.why.setdefault(r)
            return False
        if self.first is not None and b is not None and b.trapped:
            rep.undefined += fresh
            return False
        if a.how == "stopped" or b.how == "stopped":
            side = "the original" if a.how == "stopped" else "the reconstruction"
            self.why.setdefault(f"{side} could not be followed: {(a if a.how == 'stopped' else b).why}")
            return False
        rep.runs += 1
        rep.ways += fresh
        try:
            found, same = self.judge(w, a, b)
            if found is None:
                self._room(w, a, b, same)
                self._overlap(w, a, b)
        except emulate.Stop as e:
            self.why.setdefault(str(e))
            return False
        if found is not None:
            if not found.sure and (self.view.own or not libcalls.MODELS & set(found.calls)):
                self.may = self.may or found
                return found.idle and self._shows(w, given)
            rep.difference, rep.given = found, self._whole(w, given)  # or one that maid's own versions of these calls may settle: compare() goes on with them
            return True
        for r in w.why_not:
            self.why.setdefault(r)
        if fresh and not w.why_not:
            self.owed.append((w, given, same))
        return False

    def _shows(self, w: World, given: Input) -> bool:
        """Whether what the reconstruction does past the crash shows on another input: `counter = 1` does not where it was 1 already."""
        held, pairs = [c.held for c in w.path], list(dict.fromkeys((x, y) for x, y, _ in self.luck))[:16]
        for x, y in pairs:
            got = self._ask([sx.lnot(sx.cmp("eq", x, y))], held, w)
            if got and self._try_again(self._input(w, given, got)):
                return True
        return False

    def _settle(self) -> bool:
        """Ask of the ways just taken whether what was equal on one input is equal on all. True for a difference."""
        owed, self.owed = self.owed, []
        return any(self._equal(*o) for o in owed)

    def _equal(self, w: World, given: Input, same: list) -> bool:
        held = [c.held for c in w.path]
        for x, y, what in same:
            got = self._ask([sx.lnot(sx.cmp("eq", x, y))], held, w)
            if got is None:
                continue
            if not got:
                self.why.setdefault(f"{_open(what)} could not be settled")
                continue
            if self._try_again(self._input(w, given, got)):
                return True
            if about := self._partly_known(w, x, y, *held):
                self.why.setdefault(f"{_open(what)} depends on {about}")
            elif not self.why and self.may is None:
                self.why.setdefault("an input that should tell the two apart did not (a fault in maid)")
        return False

    @staticmethod
    def _partly_known(w: World, *xs: X) -> str:
        """What the solver was asked about that it takes for any number (World.term, World.unknown)."""
        names = sorted(w.syms(*xs))
        return next((n.lstrip("?!").split("#")[0] for n in names if n.startswith("?")),
                    "floating-point arithmetic" if any(n.startswith("~") for n in names) else "")

    def _try_again(self, given: Input) -> bool:
        """An input the solver says tells the two apart."""
        try:
            w, a, b = self.pair(given)
            if b is None or "stopped" in (a.how, b.how) or self.first is not None and b.trapped:
                return False
            found, same = self.judge(w, a, b)
            if found is None:
                self._room(w, a, b, same)
        except emulate.Stop:
            return False
        if found is None:
            for r in w.why_not:
                self.why.setdefault(r)
            return False
        if not found.sure:
            self.may = self.may or found
            return False
        self.report.runs += 1
        self.report.difference, self.report.given = found, self._whole(w, given)
        return True

    def _whole(self, w: World, given: Input) -> Input:
        """w's input, with all that another comparison needs to run the same one."""
        out = self._input(w, given, {})
        out.at, out.pointers, out.values = self.view, set(self.pointers), {n: v for n, (v, _) in w.values.items()}
        out.words = {(obj, off): out.values[n] for n, (obj, off, size) in w.cell_at.items() if size == 8 and n in out.values}
        return out


def _without(given: Input, name: str) -> Input:
    """The same input with nothing chosen for one symbol that turned out to be a pointer."""
    new = Input(given.seed, given.chosen, given.data, given.extra)
    new.chosen.pop(name, None)
    if name.startswith("["):
        inner, size = name[1:].rsplit("]", 1)
        cut = max(inner.rfind("+"), inner.rfind("-"))
        obj, off = (IMAGE, int(inner, 16)) if inner.startswith("0x") else (inner[:cut], int(inner[cut:], 16))
        for i in range(int(size)):
            new.data.pop((obj, off + i), None)
    return new


def _open(what: str) -> str:
    if what == STAYS:
        return f"whether the reconstruction {what} it got on every input"
    return f"whether both {'return' if what == 'returns' else what} the same on every input"


class _Use:
    """One side's use of memory outside its frame, in order: its stores, and what it reads between them."""

    def __init__(self, trace: list, fresh: set, syms):
        """fresh: blocks a call made. Nothing else points there, until the address of one is stored somewhere or given to
        a call that may keep it (alone: those of which it never is)."""
        self.stores: list = []
        self.loads: list[set] = [set()]
        self.again = False  # it reads something again after a store that may have changed it
        self.alone = set(fresh)
        last: dict = {}
        mine: dict[str, set] = {}  # what was used of a block while it was alone
        holds: dict[str, set] = {}  # block -> blocks it holds the address of

        def known(o: str) -> None:
            if o in self.alone:
                self.alone.discard(o)
                last.update(((o, k), len(self.stores)) for k in mine.get(o, ()))
                for other in holds.get(o, ()):
                    known(other)

        for load, obj, off, n, parts, how in trace:
            if load is None:
                known(obj)
                continue
            there = syms(*(x for x, _ in parts)) & self.alone if not load and parts else ()
            if obj in self.alone:
                mine.setdefault(obj, set()).update(range(off, off + n))
                holds.setdefault(obj, set()).update(there)
                continue
            if load:
                for k in range(off, off + n):
                    since = last.get((obj, k))
                    self.again |= since is not None and any(o != obj for o, *_ in self.stores[since:])
                    self.loads[-1].add((obj, k))
                    last[obj, k] = len(self.stores)
            else:
                self.stores.append((obj, off, (n, how), parts))
                self.loads.append(set())
                last.update(((obj, k), len(self.stores)) for k in range(off, off + n))
                for o in there:
                    known(o)


def _parts(x: X) -> list[X]:
    """What x is made of. Of the low bits of a choice, the low bits of each: `mov al, 0xff` leaves the rest of a pointer in rax."""
    if x.op == "trunc":
        k = x.a[0]
        while k.op in ("zext", "sext", "trunc") and k.a[0].w >= x.w:
            k = k.a[0]
        if k.op == "ite":
            return [k.a[0], *(sx.trunc(arm, x.w) for arm in k.a[1:])]
    return sx._kids(x)


def _same_order(p: _Use, q: _Use) -> bool:
    """Whether memory is used so alike that overlapping objects change both sides the same way: the same
    stores in the same order, no load of the reconstruction moved past one, and nothing read again after a
    store that may have changed it."""
    if p.again or q.again or len(p.stores) != len(q.stores):
        return False
    if any(x[:3] != y[:3] for x, y in zip(p.stores, q.stores)) or not all(k <= j for j, k in zip(p.loads, q.loads)):
        return False
    return all(_one_byte(i, j) for x, y in zip(p.stores, q.stores) for i, j in zip(x[3], y[3]))


def _one_byte(p: tuple[X, int], q: tuple[X, int]) -> bool:
    return p[0] is q[0] and p[1] == q[1] or Half.byte(p) is Half.byte(q)


def prototype(re: rebuilt.Rebuilt) -> str:
    def word(p: rebuilt.Param | None) -> str:
        if p is None:
            return "void"
        if p.kind == "pointer":
            return "char *" if p.of == "char" else "void *"
        if p.kind == "float":
            return "double" if p.size == 8 else "float"
        if p.kind == "bool":
            return "bool"
        return f"{'u' if p.kind == 'unsigned' else ''}int{8 * p.size}_t"
    ps = ", ".join(f"{word(p)}{'' if word(p).endswith('*') else ' '}{p.name}".strip() for p in re.params) or "void"
    res = word(re.result)
    return f"{res}{'' if res.endswith('*') else ' '}{re.name}({ps})"


def compare(binary, lo: int, hi: int, text: str, name: str | None = None, seconds: float = SECONDS,
            compilers=("gcc", "clang")) -> Report:
    """The function at [lo, hi) against the C in text. Raises rebuilt.Rejected when that cannot be used."""
    if binary.bitness != 64 or sx.win64(binary) or getattr(binary, "go_functions", 0):
        raise rebuilt.Rejected("only x86-64 programs for Linux, the BSDs and macOS so far, and no Go")
    end = time.monotonic() + seconds
    why, unseen = None, ""
    models = False

    def attempt(level: str, each: float = 2.0, first: Input | None = None, ccs=(), **how) -> Report:
        nonlocal why, unseen
        left = end - time.monotonic()  # the first compiler run may take a little more than there is
        re = rebuilt.load(binary, lo, text, name, ccs or compilers, level, models, max(5.0 if why is None else 1.0, left), first is not None)
        left = max(0.5 if first is None else LATE, end - time.monotonic())
        c = Comparison(binary, lo, hi, re, left if first is None else min(5.0, left), each=each, first=first, level=level, **how)
        if why is None:
            why = resultuse.reasons(binary, lo, hi, *(("nothing", 0) if re.result is None else (re.result.kind, 8 * re.result.size)))
            unseen = resultuse.unseen(binary, lo) if re.result is None or re.result.size < 8 else ""
        c.why.update(dict.fromkeys(why))
        if re.aligned > 8:
            c.why.setdefault(f"the source says that something lies at a multiple of {re.aligned}, which compilers may count on, and maid does not ask whether it does")
        rep = c.run()
        rep.narrow = c.narrow
        if unseen:
            rep.notes.append(unseen)
        return rep

    def more(level: str, each: float = 2.0, **how) -> Report | None:
        """The same again another way, when there is time for it. For a difference (first) there is: what may be behind it is looked at in any case."""
        try:
            return attempt(level, each, **how) if "first" in how or time.monotonic() < end - .5 else None
        except rebuilt.Rejected:
            return None

    def read_otherwise(rep: Report, level: str) -> bool | None:
        """Whether the same C, compiled another way, does what the original does on the input that shows a difference: the
        compilers do not agree on what it says there, so the program's own may have read it as the original does. None when
        time ran out over one of them."""
        cut = False
        for ccs, how in ((compilers, "-O0" if level != "-O0" else "-O1"), (compilers[1:], "-O2"), (compilers[1:], "-O0")):
            if not ccs:
                continue
            try:
                re = rebuilt.load(binary, lo, text, name, ccs, how, models, max(5.0, end - time.monotonic()))
                with sx.regrouping():
                    same = Comparison(binary, lo, hi, re, max(LATE, min(2.0, end - time.monotonic())), level=how).once(rep.given)
            except rebuilt.Rejected:
                continue
            if same:
                return True
            cut = cut or same is None
        return None if cut else False

    def stops(given: Input, level: str) -> bool | None:
        """Whether clang sees the C do something C gives no meaning on this input, where gcc saw none: gcc looks for that after
        it has made `a - 2 < b` into `a - 1 <= b`."""
        if not compilers[1:]:
            return False
        try:
            re = rebuilt.load(binary, lo, text, name, compilers[1:], level, models, max(5.0, end - time.monotonic()), True)
            return Comparison(binary, lo, hi, re, max(LATE, min(2.0, end - time.monotonic())), level=level, first=given).once(given, True)
        except rebuilt.Rejected:
            return False

    def settled(rep: Report, level: str) -> Report:
        """The mark, when the source as it stands does the same too: a compiler that optimises may cover up a
        variable nobody set, and a small argument may cover up that the original looks at more of it. And a
        difference, when some input shows one on which C says what the source does."""
        if rep.kind == DIFFERS:
            again, asked = more(level, first=rep.given), False
            if again is None or again.kind == DIFFERS or not again.undefined:
                asked = stops((again if again is not None and again.kind == DIFFERS and again.given else rep).given, level)
                if asked:
                    again = more(level, first=rep.given, ccs=compilers[1:])
                    if again is not None and again.kind == DIFFERS:
                        return again
                    rep.kind, rep.difference.undefined = MAY, True
                    return rep
            if again is None or not again.undefined:
                same = read_otherwise(again if again is not None and again.given else rep, level)
                if same:
                    rep.kind, rep.difference.undefined = MAY, True
                elif same is None or asked is None or again is not None and again.kind != DIFFERS and again.late:
                    rep.kind, rep.difference.late = MAY, True
                return rep
            if again.kind == DIFFERS:
                return again
            rep.kind, rep.difference.undefined = MAY, True
            return rep
        if rep.kind != VERIFIED or level == "-O0" and not rep.narrow:
            return rep
        again = more("-O0", narrow=False, overlap=False)
        if again is not None and again.kind == VERIFIED:
            rep.notes.append("compiled without optimisation it does the same")
            return rep
        rep.kind = AGREES
        if again is None:
            rep.why_not = ["there was no time to compare it compiled without optimisation too"]
        else:
            about = "compiled without optimisation" + (", and given more in an argument than its type holds" if rep.narrow else "")
            rep.why_not = [f"{about}: {again.difference.text()}" if again.difference else f"{about}: {w}" for w in again.why_not or [""]]
        return rep

    first = attempt("-O1")
    if first.kind in (DIFFERS, MAY) and libcalls.MODELS & set(first.difference.calls) \
            or first.kind == AGREES and any(f"what {n} writes is not modelled" in first.why_not for n in libcalls.MODELS):
        models = True
        first = more("-O1") or first
    if first.kind != AGREES or not first.unsettled:
        return settled(first, "-O1")
    # The solver could not show two forms of the same thing equal. Compiled another way the forms may be the same.
    for level in ("-O2", "-O0"):
        again = more(level)
        if again is None:
            break
        if again.kind not in (AGREES, UNTESTED):
            return settled(again, level)
    left = end - time.monotonic()
    if left > 4:  # and the rest of the time for the questions that were cut short
        again = more("-O1", left / 2)
        return settled(again, "-O1") if again is not None and (again.kind != AGREES or not again.unsettled) else first
    return first
