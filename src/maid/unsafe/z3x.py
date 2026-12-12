"""z3 (C++) for the symbolic claim checks, with memory safety off (unsafe/__init__.py).

symex.same and symex.always sample inputs: a disagreement is a proof, agreement is evidence. With
z3 they also ask the solver. "unsat" makes agreement a proof ("proved", not "held on N inputs").
"sat" gives an assignment, which is turned into a symex.Env and evaluated again by symex.ev
before it is used: a counterexample counts only when maid's own evaluator agrees, so a mistake in
this translation can cost a proof but cannot refute a true claim.

The translation follows symex.ev exactly: a symbol is one 64-bit word cut to the width it is read
at (Env.sym), memory is one 64-bit word per address cut to the load's width (Env.load), division
by zero gives 0, shift counts are masked as ev masks them.
"""

from __future__ import annotations

TIMEOUT_MS = 2000
STATS = {"asked": 0, "proved": 0, "refuted": 0, "unknown": 0, "rejected": 0}


class _T:
    def __init__(self, z3):
        self.z3 = z3
        self.syms: dict[str, object] = {}
        self.mem = z3.Function("mem", z3.BitVecSort(64), z3.BitVecSort(64))
        self.loads: list[object] = []  # 64-bit address terms read
        self.memo: dict = {}

    def fit(self, v, w: int):
        z3 = self.z3
        n = v.size()
        if n == w:
            return v
        return z3.Extract(w - 1, 0, v) if n > w else z3.ZeroExt(w - n, v)

    def sym(self, name: str, w: int):
        z3 = self.z3
        s = self.syms.get(name)
        if s is None:
            s = self.syms[name] = z3.BitVec(name, 64)
        return self.fit(s, w)

    def t(self, x):
        got = self.memo.get(x)
        if got is None:
            got = self.memo[x] = self._t(x)
        return got

    def _t(self, x):
        z3 = self.z3
        op, a, w = x.op, x.a, x.w
        BV = z3.BitVecVal
        if op == "c":
            return BV(a[0] & ((1 << w) - 1), w)
        if op == "s":
            if a[0].startswith("?"):
                raise ValueError("opaque")
            return self.sym(a[0], w)
        if op == "ld":
            addr = self.fit(self.t(a[0]), 64)
            self.loads.append(addr)
            return self.fit(self.fit(self.mem(addr), min(a[1] * 8, 64)), w)
        if op == "lin":
            v = BV(a[0] & ((1 << w) - 1), w)
            for t, c in a[1]:
                v = v + self.fit(self.t(t), w) * BV(c & ((1 << w) - 1), w)
            return v
        if op in ("and", "or", "xor", "mul"):
            p, q = self.fit(self.t(a[0]), w), self.fit(self.t(a[1]), w)
            return {"and": p & q, "or": p | q, "xor": p ^ q, "mul": p * q}[op]
        if op in ("shl", "lshr", "ashr"):
            p = self.fit(self.t(a[0]), w)
            n = self.fit(self.t(a[1]), w) & BV(w - 1 if w in (32, 64) else 31, w)
            return p << n if op == "shl" else (z3.LShR(p, n) if op == "lshr" else p >> n)
        if op in ("udiv", "urem", "sdiv", "srem"):
            p, q = self.fit(self.t(a[0]), w), self.fit(self.t(a[1]), w)
            f = {"udiv": z3.UDiv, "urem": z3.URem, "sdiv": lambda m, n: m / n, "srem": z3.SRem}[op]
            return z3.If(q == 0, BV(0, w), f(p, q))
        if op == "not":
            return ~self.fit(self.t(a[0]), w)
        if op in ("zext", "trunc"):
            return self.fit(self.t(a[0]), w)
        if op == "sext":
            v = self.t(a[0])
            return z3.SignExt(w - v.size(), v) if w > v.size() else self.fit(v, w)
        if op in ("eq", "ne", "ult", "ule", "slt", "sle"):
            p, q = self.t(a[0]), self.t(a[1])
            k = a[0].w
            p, q = self.fit(p, k), self.fit(q, k)
            c = {"eq": p == q, "ne": p != q, "ult": z3.ULT(p, q), "ule": z3.ULE(p, q), "slt": p < q,
                 "sle": p <= q}[op]
            return z3.If(c, BV(1, w), BV(0, w))
        if op == "lnot":
            return BV(1, w) - self.fit(self.t(a[0]), w)
        if op in ("land", "lor"):
            p, q = self.fit(self.t(a[0]), w), self.fit(self.t(a[1]), w)
            return p & q if op == "land" else p | q
        if op == "ite":
            c = self.t(a[0])
            return z3.If(c != BV(0, c.size()), self.fit(self.t(a[1]), w), self.fit(self.t(a[2]), w))
        raise ValueError(op)

    def true(self, x):
        v = self.t(x)
        return v != self.z3.BitVecVal(0, v.size())


def _env_from(model, tr: _T, sx):
    """The solver's assignment as a symex.Env: symbols and every memory word the terms read."""
    fixed = {}
    for name, s in tr.syms.items():
        fixed[name] = model.eval(s, model_completion=True).as_long()
    for addr in tr.loads:
        av = model.eval(addr, model_completion=True).as_long()
        fixed[f"[{av:#x}]"] = model.eval(tr.mem(addr), model_completion=True).as_long()
    return sx.Env(0, fixed)


def _ask(goal_false, cond, sx):
    """Is there an input where every cond holds and goal_false holds? -> (verdict, env)."""
    import z3
    STATS["asked"] += 1
    tr = _T(z3)
    try:
        s = z3.Solver()
        s.set("timeout", TIMEOUT_MS)
        for c in cond or ():
            s.add(tr.true(c))
        s.add(goal_false(tr))
        r = s.check()
    except (ValueError, z3.Z3Exception):
        STATS["unknown"] += 1
        return "unknown", None
    if r == z3.unsat:
        return "unsat", None
    if r == z3.sat:
        return "sat", _env_from(s.model(), tr, sx)
    STATS["unknown"] += 1
    return "unknown", None


def same(a, b, cond, sx):
    """'proved' (a == b whenever cond holds), ('refuted', env) checked by sx.ev, or None."""
    if a.w != b.w:
        w = min(a.w, b.w)
        a, b = sx.trunc(a, w), sx.trunc(b, w)
    verdict, env = _ask(lambda tr: tr.t(a) != tr.t(b), cond, sx)
    if verdict == "unsat":
        STATS["proved"] += 1
        return "proved", None
    if verdict == "sat":
        if all(sx.ev(c, env) for c in cond or ()) and sx.ev(a, env) != sx.ev(b, env):
            STATS["refuted"] += 1
            return "refuted", env
        STATS["rejected"] += 1
    return None, None


def always(p, cond, sx):
    verdict, env = _ask(lambda tr: tr.t(p) == tr.z3.BitVecVal(0, tr.t(p).size()), cond, sx)
    if verdict == "unsat":
        STATS["proved"] += 1
        return "proved", None
    if verdict == "sat":
        if all(sx.ev(c, env) for c in cond or ()) and not sx.ev(p, env):
            STATS["refuted"] += 1
            return "refuted", env
        STATS["rejected"] += 1
    return None, None
