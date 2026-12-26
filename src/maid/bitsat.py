"""A small SAT solver over symex expressions, in Python: is there an input on which these conditions all hold?

compare.py asks it two kinds of question. Which input takes the other side of a branch: a "sat" answer is
only used after symex.ev, which knows nothing of this file, agrees that the conditions hold on it. And is
there any input at all that does ("unsat" closes that side for good). The second answer is the one a mark
rests on, so this file keeps to a few constructions that tests/test_bitsat.py compares with trying every
input.

An expression becomes gates over its bits, the gates become clauses, and a conflict-driven search with
learning settles the clauses. Operations that are too large to write out as gates (a product of two unknown
words, a division) become fresh words, equal only when their operands are: every real input is still among
those searched, so "unsat" stays right, and a "sat" that rests on such a word fails the check above and
counts as unknown. z3 is faster, but it is C++ (docs/DECISIONS.md).
"""

from __future__ import annotations

import heapq
import time

from . import symex as sx
from .symex import X

TRUE, FALSE = 2, 3  # literals are 2*var for the variable and 2*var+1 for its negation; variable 1 is true
MAX_VARS = 300_000  # past this a question is given up, and the next one starts with a new solver
MUL_BITS = 12  # products of two unknown words are written out up to this width


class Unknown(Exception):
    """The question was not settled within its limits."""


class Solver:
    """Clauses, and a search that takes assumptions. Clauses only ever define gates or follow from them,
    so what one question teaches holds for the next."""

    def __init__(self):
        self.val = bytearray([2, 2, 1, 0])  # literal -> 1 true, 0 false, 2 open
        self.watch: list[list] = [[], [], [], []]
        self.level = [0, 0]
        self.reason: list = [None, None]
        self.phase = bytearray([0, 1])
        self.act = [0.0, 0.0]
        self.fan: list[tuple] = [(), ()]  # variable -> the variables its gate reads
        self.trail: list[int] = []
        self.lims: list[int] = []
        self.head = 0
        self.inc = 1.0
        self.heap: list = []
        self.gates: dict = {}
        self.conflicts = 0
        self.deadline = float("inf")

    # ------------------------------------------------------------------ building
    def var(self, fan: tuple = ()) -> int:
        """A new variable, as its positive literal."""
        v = len(self.level)
        if v > MAX_VARS:
            raise Unknown("the question is too large")
        if v & 4095 == 0 and time.monotonic() > self.deadline:
            raise Unknown("out of time")
        self.val += b"\x02\x02"
        self.watch.append([])
        self.watch.append([])
        self.level.append(0)
        self.reason.append(None)
        self.phase.append(0)
        self.act.append(0.0)
        self.fan.append(tuple(k >> 1 for k in fan))
        return 2 * v

    def clause(self, *lits: int) -> None:
        """Only for gates: every clause holds the gate's own new variable, so none is a unit."""
        c = list(lits)
        self.watch[c[0]].append(c)
        self.watch[c[1]].append(c)

    def known(self, k: int) -> int:
        """k, or the constant it already is on every input. Called with the search undone (Asker.ask)."""
        v = self.val[k]
        return k if v == 2 else TRUE if v else FALSE

    def and_(self, a: int, b: int) -> int:
        a, b = self.known(a), self.known(b)
        if a == FALSE or b == FALSE or a == b ^ 1:
            return FALSE
        if a == TRUE or a == b:
            return b
        if b == TRUE:
            return a
        key = (a, b) if a < b else (b, a)
        g = self.gates.get(key)
        if g is None:
            g = self.gates[key] = self.var(key)
            self.clause(g ^ 1, a)
            self.clause(g ^ 1, b)
            self.clause(g, a ^ 1, b ^ 1)
        return g

    def or_(self, a: int, b: int) -> int:
        return self.and_(a ^ 1, b ^ 1) ^ 1

    def xor(self, a: int, b: int) -> int:
        a, b = self.known(a), self.known(b)
        if a <= 3:
            return b ^ (a == TRUE)
        if b <= 3:
            return a ^ (b == TRUE)
        flip = (a & 1) ^ (b & 1)
        a, b = a & ~1, b & ~1
        if a == b:
            return FALSE ^ flip
        if a > b:
            a, b = b, a
        key = ("x", a, b)
        g = self.gates.get(key)
        if g is None:
            g = self.gates[key] = self.var((a, b))
            self.clause(g ^ 1, a, b)
            self.clause(g ^ 1, a ^ 1, b ^ 1)
            self.clause(g, a ^ 1, b)
            self.clause(g, a, b ^ 1)
        return g ^ flip

    def maj(self, a: int, b: int, c: int) -> int:
        """At least two of three: the carry of a sum, the borrow of a comparison."""
        a, b, c = self.known(a), self.known(b), self.known(c)
        for p, q, r in ((a, b, c), (b, a, c), (c, a, b)):
            if p == FALSE:
                return self.and_(q, r)
            if p == TRUE:
                return self.or_(q, r)
        if a == b or a == c:
            return a
        if b == c:
            return b
        if a == b ^ 1:
            return c
        if a == c ^ 1:
            return b
        if b == c ^ 1:
            return a
        key = ("m", *sorted((a, b, c)))
        g = self.gates.get(key)
        if g is None:
            g = self.gates[key] = self.var((a, b, c))
            for p, q in ((a, b), (a, c), (b, c)):
                self.clause(g ^ 1, p, q)
                self.clause(g, p ^ 1, q ^ 1)
        return g

    def mux(self, c: int, a: int, b: int) -> int:
        a, b, c = self.known(a), self.known(b), self.known(c)
        if c == TRUE or a == b:
            return a
        if c == FALSE:
            return b
        if a <= 3 or b <= 3 or a == b ^ 1 or c >> 1 in (a >> 1, b >> 1):
            return self.or_(self.and_(c, a), self.and_(c ^ 1, b))
        key = ("i", c, a, b)
        g = self.gates.get(key)
        if g is None:
            g = self.gates[key] = self.var((c, a, b))
            self.clause(g ^ 1, c ^ 1, a)
            self.clause(g, c ^ 1, a ^ 1)
            self.clause(g ^ 1, c, b)
            self.clause(g, c, b ^ 1)
        return g

    def all_(self, lits) -> int:
        have = {self.known(k) for k in lits} - {TRUE}
        if FALSE in have or any(k ^ 1 in have for k in have):
            return FALSE
        lits = sorted(have)
        if len(lits) < 3:
            return TRUE if not lits else lits[0] if len(lits) == 1 else self.and_(*lits)
        key = ("a", *lits)
        g = self.gates.get(key)
        if g is None:
            g = self.gates[key] = self.var(tuple(lits))
            for k in lits:
                self.clause(g ^ 1, k)
            self.clause(g, *(k ^ 1 for k in lits))
        return g

    # ------------------------------------------------------------------ searching
    def _assign(self, lit: int, why) -> None:
        self.val[lit], self.val[lit ^ 1] = 1, 0
        v = lit >> 1
        self.level[v], self.reason[v] = len(self.lims), why
        self.trail.append(lit)

    def _propagate(self):
        val, watch, trail = self.val, self.watch, self.trail
        while self.head < len(trail):
            false = trail[self.head] ^ 1
            self.head += 1
            ws = watch[false]
            i = j = 0
            n = len(ws)
            while i < n:
                c = ws[i]
                i += 1
                if c[0] == false:
                    c[0], c[1] = c[1], false
                first = c[0]
                if val[first] == 1:
                    ws[j] = c
                    j += 1
                    continue
                for k in range(2, len(c)):
                    if val[c[k]] != 0:
                        c[1], c[k] = c[k], false
                        watch[c[1]].append(c)
                        break
                else:
                    ws[j] = c
                    j += 1
                    if val[first] == 0:
                        while i < n:
                            ws[j] = ws[i]
                            i += 1
                            j += 1
                        del ws[j:]
                        self.head = len(trail)
                        return c
                    self._assign(first, c)
            del ws[j:]
        return None

    def _back(self, to: int) -> None:
        if len(self.lims) <= to:
            return
        at = self.lims[to]
        for lit in self.trail[at:]:
            v = lit >> 1
            self.val[lit] = self.val[lit ^ 1] = 2
            self.phase[v] = 1 - (lit & 1)
            self.reason[v] = None
            heapq.heappush(self.heap, (-self.act[v], v))
        del self.trail[at:]
        del self.lims[to:]
        self.head = at

    def _bump(self, v: int) -> None:
        self.act[v] += self.inc
        if self.act[v] > 1e100:
            self.act = [a * 1e-100 for a in self.act]
            self.inc *= 1e-100
        if self.val[2 * v] == 2:
            heapq.heappush(self.heap, (-self.act[v], v))

    def _learn(self, conflict) -> tuple[list[int], int]:
        """The first point every way to the conflict passes on this level, and where to go back to."""
        seen, out, open_, lit, at = set(), [0], 0, None, len(self.trail)
        now, why = len(self.lims), conflict
        while True:
            for q in why:
                v = q >> 1
                if q == lit or v in seen or self.level[v] == 0:
                    continue
                seen.add(v)
                self._bump(v)
                if self.level[v] == now:
                    open_ += 1
                else:
                    out.append(q)
            while True:
                at -= 1
                lit = self.trail[at]
                if lit >> 1 in seen:
                    break
            open_ -= 1
            if open_ == 0:
                break
            why = self.reason[lit >> 1]
        out[0] = lit ^ 1
        if len(out) == 1:
            return out, 0
        k = max(range(1, len(out)), key=lambda i: self.level[out[i] >> 1])
        out[1], out[k] = out[k], out[1]
        return out, self.level[out[1] >> 1]

    def _cone(self, lits) -> set[int]:
        out, todo = set(), [k >> 1 for k in lits]
        while todo:
            v = todo.pop()
            if v not in out:
                out.add(v)
                todo.extend(self.fan[v])
        return out

    def solve(self, assume: list[int], deadline: float, conflicts: int = 20_000) -> bool:
        """True with an assignment in self.val, or False: no assignment has every literal in assume true."""
        self._back(0)
        cone = self._cone(assume)
        self.heap = [(-self.act[v], v) for v in cone]
        heapq.heapify(self.heap)
        budget, restart, since = conflicts, 100, 0
        while True:
            c = self._propagate()
            if c is not None:
                self.conflicts += 1
                budget -= 1
                since += 1
                if not self.lims:  # the gates alone cannot contradict each other
                    raise AssertionError("bitsat: a contradiction with nothing assumed")
                if budget <= 0 or self.conflicts & 63 == 0 and time.monotonic() > deadline:
                    raise Unknown("out of time")
                learnt, to = self._learn(c)
                self._back(to)
                if len(learnt) > 1:
                    self.watch[learnt[0]].append(learnt)
                    self.watch[learnt[1]].append(learnt)
                self._assign(learnt[0], learnt if len(learnt) > 1 else None)
                self.inc *= 1.05
                continue
            if since >= restart:
                self._back(0)
                since, restart = 0, int(restart * 1.3)
                continue
            if len(self.lims) < len(assume):  # the assumptions are the first decisions
                lit = assume[len(self.lims)]
                if self.val[lit] == 0:
                    return False
                self.lims.append(len(self.trail))
                if self.val[lit] == 2:
                    self._assign(lit, None)
                continue
            v = None
            while self.heap:
                k = heapq.heappop(self.heap)[1]
                if self.val[2 * k] == 2 and k in cone:
                    v = k
                    break
            if v is None:
                return True
            self.lims.append(len(self.trail))
            self._assign(2 * v + 1 - self.phase[v], None)


class Bits:
    """Expressions as lists of literals, lowest bit first, in one Solver."""

    def __init__(self):
        self.s = Solver()
        self.memo: dict[X, list[int]] = {}
        self.words: dict[str, list[int]] = {}  # symbol -> its bits
        self.free: dict = {}  # (operation, operand bits) -> the fresh word that stands for it

    def sym(self, name: str, w: int) -> list[int]:
        got = self.words.setdefault(name, [])
        while len(got) < w:
            got.append(self.s.var())
        return got[:w]

    def bits(self, x: X) -> list[int]:
        todo = [x]
        while todo:  # children first, without recursion: a hash loop nests thousands deep
            k = todo[-1]
            if k in self.memo:
                todo.pop()
                continue
            kids = [c for c in sx._kids(k) if c not in self.memo]
            if kids:
                todo.extend(kids)
                continue
            self.memo[k] = out = self._bits(k)
            if len(out) != k.w:
                raise AssertionError(f"{k.op}: {len(out)} bits for {k.w}")
            todo.pop()
        return self.memo[x]

    # ------------------------------------------------------------------ words
    def add(self, a: list[int], b: list[int], c: int = FALSE) -> list[int]:
        s, out = self.s, []
        for p, q in zip(a, b):
            out.append(s.xor(s.xor(p, q), c))
            c = s.maj(p, q, c)
        return out

    def less(self, a: list[int], b: list[int], signed: bool) -> int:
        if signed:
            a, b = [*a[:-1], a[-1] ^ 1], [*b[:-1], b[-1] ^ 1]
        c = FALSE
        for p, q in zip(a, b):
            c = self.s.maj(p ^ 1, q, c)
        return c

    def same(self, a: list[int], b: list[int]) -> int:
        return self.s.all_([self.s.xor(p, q) ^ 1 for p, q in zip(a, b)])

    def times(self, a: list[int], k: int) -> list[int]:
        """a times a constant, by the fewest additions and subtractions of shifted copies."""
        w, out, at = len(a), None, 0
        while k and at < w:
            if k & 1:
                minus = k & 3 == 3
                part = [FALSE] * at + a[:w - at]
                if out is None and not minus:
                    out = part
                else:
                    out = self.add(out or [FALSE] * w, [p ^ 1 for p in part] if minus else part, TRUE if minus else FALSE)
                k = k + 1 if minus else k - 1
            k >>= 1
            at += 1
        return out if out is not None else [FALSE] * w

    @staticmethod
    def const(v: int, w: int) -> list[int]:
        return [TRUE if v >> i & 1 else FALSE for i in range(w)]

    def sum(self, const: int, terms, w: int) -> tuple[list[int], list[int]]:
        """(what is added, what is taken away): two sums, so that a comparison with 0 needs no subtraction."""
        pos, neg = [], []
        for t, c in terms:
            c = sx.signed(c, w)
            (pos if c > 0 else neg).append(self.times(self.memo[t], abs(c)))
        out = []
        for side, k in ((pos, const), (neg, 0)):
            acc = None
            for p in side:
                acc = p if acc is None else self.add(acc, p)
            if acc is None:
                acc = self.const(k, w)
            elif k:
                acc = self.add(acc, self.const(k, w))
            out.append(acc)
        return out[0], out[1]

    def stand_in(self, x: X, key: tuple) -> list[int]:
        got = self.free.get(key)
        if got is None:
            fan = tuple(k for part in key if isinstance(part, tuple) for k in part if k > 3)
            got = self.free[key] = [self.s.var(fan) for _ in range(x.w)]
        return got

    def _bits(self, x: X) -> list[int]:
        op, a, w, s, m = x.op, x.a, x.w, self.s, self.memo
        if op == "c":
            return self.const(a[0], w)
        if op == "s":
            return self.sym(a[0], w)
        if op == "lin":
            up, down = self.sum(a[0], a[1], w)
            return self.add(up, [k ^ 1 for k in down], TRUE) if any(k != FALSE for k in down) else up
        if op in ("and", "or", "xor"):
            f = {"and": s.and_, "or": s.or_, "xor": s.xor}[op]
            return [f(p, q) for p, q in zip(m[a[0]], m[a[1]])]
        if op == "not":
            return [k ^ 1 for k in m[a[0]]]
        if op == "mul":
            p, q = m[a[0]], m[a[1]]
            tops = [max((i + 1 for i, k in enumerate(v) if k != FALSE), default=0) for v in (p, q)]
            if min(tops) > MUL_BITS:
                return self.stand_in(x, ("mul", *sorted((tuple(p), tuple(q)))))
            if tops[0] < tops[1]:
                p, q = q, p
            acc = [FALSE] * w
            for i, k in enumerate(q):
                if k != FALSE:
                    acc = self.add(acc, [FALSE] * i + [s.and_(k, b) for b in p[:w - i]])
            return acc
        if op in ("shl", "lshr", "ashr"):
            v, n = m[a[0]], m[a[1]]
            stages = w.bit_length() - 1 if w in (32, 64) else 5  # as symex.ev masks the count
            fill = v[-1] if op == "ashr" else FALSE
            for i, k in enumerate(n[:stages]):
                d = min(1 << i, w)
                moved = [FALSE] * d + v[:w - d] if op == "shl" else v[d:] + [fill] * d
                v = [s.mux(k, p, q) for p, q in zip(moved, v)]
            return v
        if op == "zext":
            return m[a[0]] + [FALSE] * (w - a[0].w)
        if op == "sext":
            return m[a[0]] + [m[a[0]][-1]] * (w - a[0].w)
        if op == "trunc":
            return m[a[0]][:w]
        if op in ("eq", "ne"):
            if a[1].op == "c" and a[1].a[0] == 0 and a[0].op == "lin":
                up, down = self.sum(a[0].a[0], a[0].a[1], a[0].w)
                r = self.same(up, down)
            else:
                r = self.same(m[a[0]], m[a[1]])
            return [r ^ (op == "ne")]
        if op in ("ult", "slt"):
            return [self.less(m[a[0]], m[a[1]], op == "slt")]
        if op in ("ule", "sle"):
            return [self.less(m[a[1]], m[a[0]], op == "sle") ^ 1]
        if op == "lnot":
            return [m[a[0]][0] ^ 1]
        if op in ("land", "lor"):
            return [(s.and_ if op == "land" else s.or_)(m[a[0]][0], m[a[1]][0])]
        if op == "ite":
            c = m[a[0]][0]
            return [s.mux(c, p, q) for p, q in zip(m[a[1]], m[a[2]])]
        if op in ("udiv", "sdiv", "urem", "srem", "umulh", "smulh"):
            return self.stand_in(x, (op, tuple(m[a[0]]), tuple(m[a[1]])))
        raise ValueError(f"no gates for {op}")


class Asker:
    """Questions about one function's inputs. near(name) gives the value a symbol had on a known input: the
    search tries it first, so an answer changes as little of that input as it can."""

    def __init__(self, seconds: float = 2.0):
        self.seconds = seconds
        self.deadline = float("inf")  # for every question together
        self.b = Bits()
        self.asked = self.unknown = 0

    def ask(self, conds: list[X], near=None, seconds: float | None = None) -> dict[str, int] | None:
        """The symbols' values on an input where every condition holds; None when there is no such input.
        Raises Unknown when neither is settled."""
        self.asked += 1
        if len(self.b.s.level) > MAX_VARS // 2:
            self.b = Bits()
        conds = [c for c in conds if c.const != 1]
        if any(c.const == 0 for c in conds):
            return None
        b, deadline = self.b, min(time.monotonic() + (seconds or self.seconds), self.deadline)
        b.s.deadline = deadline
        try:
            b.s._back(0)
            lits = [b.bits(c)[0] for c in conds]
            if FALSE in lits:
                return None
            names = sorted(set().union(*(c.syms() for c in conds))) if conds else []
            for n in names if near is not None else ():
                v = near(n)
                if v is not None:
                    for i, k in enumerate(b.words.get(n, ())):
                        b.s.phase[k >> 1] = v >> i & 1
            if not b.s.solve([k for k in dict.fromkeys(lits) if k != TRUE], deadline):
                return None
        except Unknown:
            self.unknown += 1
            raise
        val = b.s.val
        out = {n: sum((val[k] == 1) << i for i, k in enumerate(b.words.get(n, ()))) for n in names}
        env = sx.Env(0, out)
        if all(sx.ev(c, env) for c in conds):
            return out
        self.unknown += 1
        raise Unknown("the answer rests on a product or a division maid does not write out")
