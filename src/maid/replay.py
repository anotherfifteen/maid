"""Checks each contract (contracts.py) against paths through the same function, one at a time.

A contract is computed from what all ways into a block agree on. Here symex.Executor walks single paths
instead, from the entry to a return, and picks inputs that take each path. On such inputs everything the
contract says must fit: the conditions of every call and write the path makes hold, what is written is
what the contract says, and one of its results, under its conditions, is what the path returns. A
contract that does not fit is wrong, whichever of the two is at fault, and is not shown (spec.py).

What a path cannot settle (a value a loop changes, an instruction symex.py does not model) is left open,
never counted against the contract. Nothing is executed.
"""

from __future__ import annotations

import time
from dataclasses import dataclass, field

from . import libsigs, symex as sx
from .contracts import Contract, Program
from .dataflow import In, Steps, Ways
from .symex import X

PATHS, SAMPLES = 48, 3


class _Walker(Steps, sx.Executor):
    """An executor that notes the value each load gave."""

    def load(self, s, a, nbytes: int, at: int) -> X:
        v = super().load(s, a, nbytes, at)
        s.derefs.append((at, v, nbytes, "value"))
        return v


class _Open(Exception):
    """Not settled by one path."""


@dataclass
class Checked:
    paths: int = 0  # paths some input was found for
    facts: int = 0  # facts found to hold on one
    wrong: list[str] = field(default_factory=list)


class _Run:
    """What one path makes of the names a contract uses, for one choice of inputs."""

    def __init__(self, c: Contract, path: sx.Path, env: sx.Env):
        self.x, self.flow, self.env = c.words.x, c.words.flow, env
        self.trace = path.trace
        # the first time counts: symex walks on past a call that does not return, and may get here again
        self.loaded = {at: v for at, v, _, k in reversed(path.derefs) if k == "value"}
        self.memo: dict[str, int | None] = {}

    def name(self, n: str) -> int:
        if n not in self.memo:
            self.memo[n] = None  # in terms of itself: open
            self.memo[n] = self._name(n)
        if self.memo[n] is None:
            raise _Open(n)
        return self.memo[n]

    def _name(self, n: str) -> int | None:
        bd = self.x.body
        n = n.removeprefix("!")  # "old x": what x held when it was read
        if n in self.flow.ex.loads:
            at = self.flow.ex.loads[n][2]
            v = self.loaded.get(at)
            return None if v is None or self.x.owner.get(at) in bd.loop or _strange(v) else sx.ev(v, self.env)
        if n in self.flow.meet:
            b = int(n.rsplit("~", 1)[1], 16)
            if b in bd.loop or b not in self.trace:
                return None
            k = self.trace.index(b)
            before = self.x.owner.get(self.trace[k - 1]) if k else None
            ys = [y for p, y in self.flow.meet[n] if p == before]
            return self.value(ys[0]) if ys else None
        if n.startswith("ret@") and self.x.owner.get(int(n[4:], 16)) in bd.loop or n.startswith("?"):
            return None
        return self.env.sym(n, 64)

    def value(self, v: X) -> int:
        return sx.ev(v, sx.Env(0, {n: self.name(n) for n in v.syms()}))

    def holds(self, q) -> bool | None:
        if isinstance(q, Ways):
            ways = [[self.holds(k) for k, _ in w] for w in q.ways]
            return True if any(all(k is True for k in w) for w in ways) else False if all(False in w for w in ways) else None
        try:
            v = self.value(q.value if isinstance(q, In) else q)
        except _Open:
            return None
        return q.holds(v) if isinstance(q, In) else bool(v)


def _nothing(p: Program, c: Contract, r: X) -> bool:
    """Whether a path sets no result: what rax held at the entry, or after a library function that returns nothing."""
    r = r.a[0] if r.op in ("trunc", "zext") else r
    if r.op != "s" or not r.a[0].startswith("ret@"):
        return "rax0" in r.syms()
    s = c.words.sites.get(int(r.a[0][4:], 16))
    return s is not None and s.name is not None and p.own(s.target) is None and libsigs.bare(s.name) in libsigs.VOID


def _strange(v: X) -> bool:
    return any(n.startswith("?") and not n.startswith("?clobbered") for n in v.syms())


def check(p: Program, c: Contract, walker: _Walker) -> Checked:
    """How a contract fares on a sample of its function's paths."""
    out = Checked()
    x = c.words.x
    noreturn = {s.at for s, _ in x.calls if s.noreturn}
    for path in walker.run(c.lo, c.lo, c.hi):
        if path.end not in ("ret", "tail", "exit") or path.unmodelled or any(_strange(q) for q in path.cond):
            continue
        # up to a call that does not return, or that the path walks on from into what is not this function's
        cut = next((k + (a in noreturn) for k, a in enumerate(path.trace) if a in noreturn or a not in x.owner), None)
        trace = path.trace[:cut]
        seen = set(trace)
        stores = {at: (a, v) for at, a, v in reversed(path.stored)}
        got = 0
        for env in sx.envs(SAMPLES, path.cond, tries=240):
            got += 1
            run = _Run(c, path, env)
            ways: dict[int, list[str]] = {}  # writes with several places: what speaks against each
            for f in c.facts:
                if f.kind == "return" or f.at not in seen or x.owner.get(f.at) in x.body.loop:
                    continue
                told = ways.setdefault(f.at, []) if f.way else out.wrong
                if f.site is not None and f.site.tail and not (path.end == "tail" and path.trace[-1] == f.at):
                    continue  # a branch into another function, not taken here
                n = len(told)
                bad = [q for q, _ in f.conds if run.holds(q) is False]
                if bad:
                    told.append(f"{f.at:#x}: {c.words.fill(f.text)}: reached on a path where a condition said to be needed does not hold")
                elif f.kind in ("write", "local") and f.addr is not None and isinstance(f.value, X) and f.at in stores:
                    a, v = stores[f.at]
                    if not _strange(a) and not _strange(v):
                        try:
                            if run.value(f.addr) != sx.ev(a, env) or (run.value(f.value) ^ sx.ev(v, env)) & sx.mask(min(f.value.w, v.w)):
                                told.append(f"{f.at:#x}: {c.words.fill(f.text)}: a path writes something else")
                        except _Open:
                            pass
                if f.way and len(told) == n:
                    told.append("")  # this one fits
                out.facts += 1
            out.wrong += [bad[0] for bad in ways.values() if all(bad)]
            r = path.regs.get("rax")
            if cut is None and path.end == "ret" and c.known.get("outputs") and r is not None and not _strange(r) \
                    and not _nothing(p, c, r):
                rows = [f for f in c.facts if f.kind == "return" and not any(run.holds(q) is False for q, _ in f.conds)]
                fits = not rows and not any(f.kind == "return" for f in c.facts)
                for f in rows:
                    try:
                        fits = fits or f.value is None or not (run.value(f.value) ^ sx.ev(r, env)) & sx.mask(min(f.value.w, 32))
                    except _Open:
                        fits = True
                if not fits:
                    out.wrong.append(f"{path.addr:#x}: a path returns {sx.show(r)[:80]}, which no result listed for it is")
                out.facts += 1
            if out.wrong:
                return out
        out.paths += got > 0
    return out


def check_all(p: Program, contracts: list[Contract], deadline: float | None = None) -> dict[int, Checked]:
    """Function -> how its contract fared; those with no words, or past the deadline, are not in it."""
    out = {}
    for c in sorted(contracts, key=lambda c: c.hi - c.lo):
        if c.words is None or c.part_of is not None:
            continue
        if deadline is not None and time.monotonic() > deadline:
            break
        walker = _Walker(p.b, max_paths=PATHS, visits=2, max_steps=1500, budget=20_000)
        walker.kept, walker.own = p.kept, p.own
        out[c.lo] = check(p, c, walker)
    return out
