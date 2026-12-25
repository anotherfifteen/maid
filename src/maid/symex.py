"""Symbolic execution of one function's x86 code, in Python, for checking claims about values.

Nothing here runs the sample. Each instruction is decoded by iced-x86 (Rust) and its effect is
written down as an expression over the function's inputs: the registers at entry (`rdi0`), what
memory held at entry (`[rdi0+0x8]`), and what each call returned (`ret@0x1383`). A path through
the function is the list of branch conditions that lead along it. Checks then ask questions of
those expressions: is the value passed to sleep a constant, does opcode 3's handler leave
`ecx0*3` in ecx, is this call reached whether or not strcmp matched.

Expressions are compared by evaluating them on many assignments of their inputs (zero, one,
minus one, sign bits, random words). A difference is a proof that two expressions differ, with
the assignment as the witness. Agreement on every sample is strong evidence, not a proof; the
report says "held on N inputs", never "proved equal". No SMT solver by default: z3 is C++ and maid
aims to be memory safe (docs/DECISIONS.md). With memory safety off (`--memory-safe off`, unsafe/)
and z3 installed, same() and always() also ask z3 after sampling agrees: unsat is a proof, and a
model is a counterexample that counts only once ev() confirms it (unsafe/z3x.py).

What the model is, and is not:
- one function at a time; a call returns a fresh value `ret@site` and clobbers the caller-saved
  registers (noted as unknown); a call that never returns (exit, abort) ends the path;
- memory is a list of stores on this path; a load reads the latest store to the same address
  expression, the file's bytes for a constant address in a read-only section, or else a fresh
  input `[addr]`. Two different address expressions are assumed not to alias (as flow.py does);
- loops are followed at most `visits` times per block per path, and paths are capped;
- an instruction it does not model makes its outputs unknown (`?`), and a check that touches an
  unknown value answers "unknown", never "refuted".
"""

from __future__ import annotations

import contextlib
import itertools
import threading
import weakref
import zlib
from dataclasses import dataclass, field

import iced_x86 as ix

from .cfg import NORETURN
from .libsigs import INTO_FIRST, ONLY_READS

_MN = {getattr(ix.Mnemonic, n): n.lower() for n in dir(ix.Mnemonic) if not n.startswith("_")}
_CC = {getattr(ix.ConditionCode, n): n.lower() for n in dir(ix.ConditionCode) if not n.startswith("_")}
_REGNAME = {getattr(ix.Register, n): n.lower() for n in dir(ix.Register) if not n.startswith("_")}
_IMM = {getattr(ix.OpKind, n) for n in dir(ix.OpKind) if n.startswith("IMMEDIATE")}
_CALLS = (ix.FlowControl.CALL, ix.FlowControl.INDIRECT_CALL)
_BRANCH = {ix.OpKind.NEAR_BRANCH16, ix.OpKind.NEAR_BRANCH32, ix.OpKind.NEAR_BRANCH64}
_HIGH8 = {ix.Register.AH, ix.Register.CH, ix.Register.DH, ix.Register.BH}
_ES_DI = {ix.OpKind.MEMORY_ESDI, ix.OpKind.MEMORY_ESEDI, ix.OpKind.MEMORY_ESRDI}  # where stos and movs write
_ONLY_WRITES = {ix.OpAccess.WRITE, ix.OpAccess.COND_WRITE, ix.OpAccess.NONE, ix.OpAccess.NO_MEM_ACCESS}
_WRITES = {ix.OpAccess.WRITE, ix.OpAccess.READ_WRITE, ix.OpAccess.COND_WRITE, ix.OpAccess.READ_COND_WRITE}
_INFO = ix.InstructionInfoFactory()
GPR64 = ("rax", "rcx", "rdx", "rbx", "rsp", "rbp", "rsi", "rdi", "r8", "r9", "r10", "r11", "r12", "r13",
         "r14", "r15")
SYSV_ARGS = ("rdi", "rsi", "rdx", "rcx", "r8", "r9")
WIN64_ARGS = ("rcx", "rdx", "r8", "r9")
CALLER_SAVED = ("rax", "rcx", "rdx", "rsi", "rdi", "r8", "r9", "r10", "r11")
CALLER_SAVED_WIN = ("rax", "rcx", "rdx", "r8", "r9", "r10", "r11")
_NORET = {n.lstrip("_") for n in NORETURN}


def mask(w: int) -> int:
    return (1 << w) - 1


def signed(v: int, w: int) -> int:
    v &= mask(w)
    return v - (1 << w) if v >> (w - 1) & 1 else v


# ---------------------------------------------------------------------------------- expressions
class X:
    """An immutable expression of width w bits. op is one of:
    c (a: value), s (a: name), ld (a: address, bytes), lin (a: const, ((term, coef), ...)),
    and, or, xor, mul, shl, lshr, ashr, udiv, sdiv, urem, srem, not, zext, sext, trunc,
    eq, ne, ult, ule, slt, sle (width 1), lnot, land, lor (width 1), ite (cond, a, b)."""

    __slots__ = ("op", "a", "w", "_h", "_s", "_d", "_n", "depth", "__weakref__")
    # Hash-consed: one object per distinct expression, so equality is identity. Comparing two
    # separately built copies of a shared graph field by field takes time exponential in its depth
    # (mixed boolean-arithmetic obfuscation builds exactly such graphs).
    _interned: weakref.WeakValueDictionary = weakref.WeakValueDictionary()
    # Review's verifiers are threads, each with its own Executor, and all share this table. A lookup
    # and the insert after it are two steps: without the lock two threads could each build "the"
    # object for one expression, and equality by identity then calls equal values different (an
    # entry register no longer matches itself, so a pointer use or an untouched rax is missed).
    _lock = threading.Lock()

    def __new__(cls, op: str, a: tuple, w: int):
        key = (op, a, w)
        got = cls._interned.get(key)
        if got is not None:
            return got
        with cls._lock:
            got = cls._interned.get(key)
            if got is not None:
                return got
            return cls._make(key, op, a, w)

    @classmethod
    def _make(cls, key: tuple, op: str, a: tuple, w: int) -> "X":
        self = object.__new__(cls)
        self.op, self.a, self.w = op, a, w
        self._h = hash(key)
        self._s = None
        self._d = None
        self._n = None
        dep = 0
        for k in a:
            if isinstance(k, X):
                dep = max(dep, k.depth)
            elif isinstance(k, tuple):
                for t in k:
                    if isinstance(t, tuple) and t and isinstance(t[0], X):
                        dep = max(dep, t[0].depth)
        self.depth = dep + 1
        cls._interned[key] = self
        return self

    def __init__(self, op: str, a: tuple, w: int):
        pass  # set up once in __new__

    def __hash__(self):
        return self._h

    def __eq__(self, o):
        return self is o

    def __reduce__(self):
        return (X, (self.op, self.a, self.w))

    def __repr__(self):
        return show(self)

    @property
    def const(self) -> int | None:
        return self.a[0] if self.op == "c" else None

    def syms(self) -> frozenset[str]:
        if self._n is None:
            self._n = frozenset(k.a[0] for k in _walk(self) if k.op == "s")
        return self._n

    @property
    def opaque(self) -> bool:
        return any(n.startswith("?") for n in self.syms())

    def has(self, sub: "X") -> bool:
        if self == sub:
            return True
        return any(isinstance(k, X) and k.has(sub) for k in _kids(self))


def _kids(x: X):
    if x.op == "lin":
        return [t for t, _ in x.a[1]]
    if x.op in ("c", "s"):
        return []
    return [k for k in x.a if isinstance(k, X)]


def _walk(x: X):
    """Every node of x once (x is a graph: shared parts are visited once)."""
    seen, todo = set(), [x]
    while todo:
        k = todo.pop()
        if id(k) in seen:
            continue
        seen.add(id(k))
        yield k
        todo.extend(_kids(k))


def _syms(x: X, out: set[str]) -> None:
    out.update(k.a[0] for k in _walk(x) if k.op == "s")


def C(v: int, w: int) -> X:
    return X("c", (v & mask(w),), w)


def S(name: str, w: int = 64) -> X:
    return X("s", (name,), w)


def Ld(addr: X, nbytes: int) -> X:
    return X("ld", (addr, nbytes), nbytes * 8)


def _lin_parts(x: X) -> tuple[int, dict]:
    if x.op == "c":
        return x.a[0], {}
    if x.op == "lin":
        return x.a[0], dict(x.a[1])
    return 0, {x: 1}


def _mk_lin(const: int, terms: dict, w: int) -> X:
    m = mask(w)
    terms = {t: c & m for t, c in terms.items() if c & m}
    const &= m
    if not terms:
        return C(const, w)
    if const == 0 and len(terms) == 1:
        (t, c), = terms.items()
        if c == 1:
            return t
    return X("lin", (const, tuple(sorted(terms.items(), key=lambda kv: show(kv[0])))), w)


def add(a: X, b: X) -> X:
    w = a.w
    ca, ta = _lin_parts(a)
    cb, tb = _lin_parts(b)
    for t, c in tb.items():
        ta[t] = ta.get(t, 0) + c
    return _mk_lin(ca + cb, ta, w)


def neg(a: X) -> X:
    c, t = _lin_parts(a)
    return _mk_lin(-c, {k: -v for k, v in t.items()}, a.w)


def sub(a: X, b: X) -> X:
    return add(a, neg(b))


def apart(a: X, b: X) -> int | None:
    """a - b, signed, when it is a constant: sub() without making the difference."""
    if a.w != b.w:
        d = sub(a, b)
        return signed(d.a[0], d.w) if d.op == "c" else None
    (ca, ta), (cb, tb) = ((x.a[0], ()) if x.op == "c" else x.a if x.op == "lin" else (0, ((x, 1),)) for x in (a, b))
    if ta != tb and (len(ta) != len(tb) or dict(ta) != dict(tb)):
        return None
    return signed((ca - cb) & mask(a.w), a.w)


def mul(a: X, b: X) -> X:
    w = a.w
    if b.op != "c" and a.op == "c":
        a, b = b, a
    if b.op == "c":
        k = b.a[0]
        c, t = _lin_parts(a)
        return _mk_lin(c * k, {x: v * k for x, v in t.items()}, w)
    return X("mul", tuple(sorted((a, b), key=show)), w)


def mulh(op: str, a: X, b: X) -> X:
    """The upper half of a product twice as wide (umulh of unsigned numbers, smulh of signed ones). Only
    dataflow.Steps makes these: shift() masks an amount as the processor does, so no 128-bit value can be
    shifted by 64 with it."""
    a, b = sorted((a, b), key=lambda k: (k.op == "c", show(k)))
    if a.op == "c" and b.op == "c":
        p, q = (a.a[0], b.a[0]) if op == "umulh" else (signed(a.a[0], a.w), signed(b.a[0], b.w))
        return C(p * q >> a.w, a.w)
    return X(op, (a, b), a.w)


def bitop(op: str, a: X, b: X) -> X:
    w = a.w
    if a.op == "c" and b.op == "c":
        f = {"and": lambda x, y: x & y, "or": lambda x, y: x | y, "xor": lambda x, y: x ^ y}[op]
        return C(f(a.a[0], b.a[0]), w)
    if a.op == "c":
        a, b = b, a
    if b.op == "c":
        k = b.a[0]
        if op == "and" and k == 0:
            return C(0, w)
        if op == "and" and k == mask(w):
            return a
        if op in ("or", "xor") and k == 0:
            return a
        if op == "or" and k == mask(w):
            return b
    if a == b:
        return C(0, w) if op == "xor" else a
    if op in (a.op, b.op) and getattr(_how, "regroup", False):
        return _regroup(op, a, b)
    return X(op, tuple(sorted((a, b), key=show)), w)


_how = threading.local()


@contextlib.contextmanager
def regrouping():
    """While it is on, a ^ (b ^ c) and (a ^ b) ^ c are one expression, and so with & and |. For comparing what
    two compilers made of the same source; what the rest of maid prints is written as the code computes it."""
    was = getattr(_how, "regroup", False)
    _how.regroup = True
    try:
        yield
    finally:
        _how.regroup = was


def _regroup(op: str, a: X, b: X, most: int = 24) -> X:
    w, parts, todo = a.w, [], [a, b]
    while todo:
        x = todo.pop()
        if x.op == op and len(parts) + len(todo) < most:
            todo += x.a
        else:
            parts.append(x)
    k, kept = C(mask(w) if op == "and" else 0, w), {}
    for x in parts:
        if x.op == "c":
            k = bitop(op, k, x)
        elif op == "xor" and x in kept:  # what is there twice is gone
            del kept[x]
        else:
            kept[x] = None
    out = k
    for i, x in enumerate(sorted(kept, key=show)):
        out = X(op, tuple(sorted((out, x), key=show)), w) if i else x
    return bitop(op, out, k) if kept and out.op != op else _with(op, out, k) if kept else k


def _with(op: str, x: X, k: X) -> X:
    """x op k, x being of that operation already and k a number."""
    v, w = k.a[0], x.w
    if v == (mask(w) if op == "and" else 0):
        return x
    if op != "xor" and v == (0 if op == "and" else mask(w)):
        return k
    return X(op, tuple(sorted((x, k), key=show)), w)


def shift(op: str, a: X, n: X) -> X:
    w = a.w
    if n.op == "c":
        k = n.a[0] & (w - 1 if w in (32, 64) else 31)
        if k == 0:
            return a
        if op == "shl":
            return mul(a, C(1 << k, w))
        if a.op == "c":
            v = a.a[0] >> k if op == "lshr" else (signed(a.a[0], w) >> k)
            return C(v, w)
        n = C(k, w)
    return X(op, (a, n), w)


def ext(op: str, a: X, w: int) -> X:
    if a.w == w:
        return a
    if a.op == "c":
        return C(a.a[0] if op == "zext" else signed(a.a[0], a.w), w)
    return X(op, (a,), w)


def trunc(a: X, w: int, _memo: dict | None = None) -> X:
    """The low w bits of a. Memoized per call, as subst is: a hash's rounds share all that came before."""
    if a.op not in ("lin", "and", "or", "xor", "mul") or a.w <= w:
        return _trunc(a, w, {})
    memo = {} if _memo is None else _memo
    got = memo.get(a)
    if got is None:
        got = memo[a] = _trunc(a, w, memo)
    return got


def _trunc(a: X, w: int, memo: dict) -> X:
    if a.w == w:
        return a
    if a.w < w:
        return ext("zext", a, w)
    if a.op == "c":
        return C(a.a[0], w)
    if a.op in ("zext", "sext") and a.a[0].w <= w:
        return ext(a.op, a.a[0], w)
    if a.op == "lin":  # the low bits of a sum depend only on the low bits of its parts
        c, t = _lin_parts(a)
        terms: dict = {}
        for k, v in t.items():
            tk = trunc(k, w, memo)
            terms[tk] = terms.get(tk, 0) + v
        out = _mk_lin(c, {}, w)
        for k, v in terms.items():
            out = add(out, mul(k, C(v, w)))
        return out
    if a.op in ("and", "or", "xor", "mul"):
        p, q = (trunc(k, w, memo) for k in a.a)
        return mul(p, q) if a.op == "mul" else bitop(a.op, p, q)
    return X("trunc", (a,), w)


def _ite_consts(x: X):
    """(c, a, b) when x is ite(c, a, b) with constant arms, seen through zext/sext/trunc."""
    if x.op == "ite" and x.a[1].op == "c" and x.a[2].op == "c":
        return x.a
    if x.op in ("zext", "sext", "trunc"):
        k = _ite_consts(x.a[0])
        if k is not None:
            f = (lambda v: trunc(v, x.w)) if x.op == "trunc" else (lambda v: ext(x.op, v, x.w))
            return k[0], f(k[1]), f(k[2])
    return None


def cmp(op: str, a: X, b: X) -> X:
    if a.op == "c" and b.op == "c":
        return C(int(_cmp(op, a.a[0], b.a[0], a.w)), 1)
    # A compare of a two-way constant choice with a constant is that choice's condition, its
    # negation, or a constant: the state-variable test of a flattened dispatcher.
    for x, k, flip in ((a, b, False), (b, a, True)):
        ic = _ite_consts(x) if k.op == "c" else None
        if ic is not None:
            c, t, f = ic
            rt = cmp(op, k, t) if flip else cmp(op, t, k)
            rf = cmp(op, k, f) if flip else cmp(op, f, k)
            if rt.op == "c" and rf.op == "c":
                if rt.a[0] == rf.a[0]:
                    return rt
                return c if rt.a[0] else lnot(c)
    if a == b:
        return C(int(op in ("eq", "ule", "sle")), 1)
    if op == "ne":
        return lnot(cmp("eq", a, b))
    if op == "eq":
        d = sub(a, b)  # a == b exactly when a - b == 0: one canonical form for the same test
        if d.op == "c":
            return C(int(d.a[0] == 0), 1)
        return X("eq", (d, C(0, a.w)), 1)
    return X(op, (a, b), 1)


def _cmp(op: str, x: int, y: int, w: int) -> bool:
    if op in ("slt", "sle"):
        x, y = signed(x, w), signed(y, w)
    return {"eq": x == y, "ne": x != y, "ult": x < y, "ule": x <= y, "slt": x < y, "sle": x <= y}[op]


def lnot(p: X) -> X:
    if p.op == "c":
        return C(1 - p.a[0], 1)
    if p.op == "lnot":
        return p.a[0]
    return X("lnot", (p,), 1)


def land(a: X, b: X) -> X:
    if a.op == "c":
        return b if a.a[0] else a
    if b.op == "c":
        return a if b.a[0] else b
    return X("land", (a, b), 1)


def lor(a: X, b: X) -> X:
    if a.op == "c":
        return a if a.a[0] else b
    if b.op == "c":
        return b if b.a[0] else a
    return X("lor", (a, b), 1)


def ite(c: X, a: X, b: X) -> X:
    if c.op == "c":
        return a if c.a[0] else b
    if a == b:
        return a
    return X("ite", (c, a, b), a.w)


def subst(x: X, m: dict, _memo: dict | None = None) -> X:
    """x with each sub-expression in m replaced (registers at entry by their values elsewhere).
    Memoized per call: a shared sub-expression is rebuilt once, not once per path to it."""
    if x in m:
        return m[x]
    if _memo is None:
        _memo = {}
    got = _memo.get(id(x))
    if got is not None:
        return got[1]
    r = _subst(x, m, _memo)
    _memo[id(x)] = (x, r)  # keeps x alive, so its id is not reused during this call
    return r


def _subst(x: X, m: dict, memo: dict) -> X:
    def subst(v, m):  # the memoized recursion
        if v in m:
            return m[v]
        got = memo.get(id(v))
        if got is not None:
            return got[1]
        r = _subst(v, m, memo)
        memo[id(v)] = (v, r)
        return r
    op, a, w = x.op, x.a, x.w
    if op in ("c", "s"):
        return x
    if op == "lin":
        out = C(a[0], w)
        for t, c in a[1]:
            out = add(out, mul(subst(t, m), C(c, w)))
        return out
    if op == "ld":
        return Ld(subst(a[0], m), a[1])
    k = [subst(v, m) if isinstance(v, X) else v for v in a]
    if op in ("and", "or", "xor"):
        return bitop(op, k[0], k[1])
    if op == "mul":
        return mul(k[0], k[1])
    if op in ("shl", "lshr", "ashr"):
        return shift(op, k[0], k[1])
    if op in ("zext", "sext"):
        return ext(op, k[0], w)
    if op == "trunc":
        return trunc(k[0], w)
    if op in ("eq", "ne", "ult", "ule", "slt", "sle"):
        return cmp(op, k[0], k[1])
    if op == "lnot":
        return lnot(k[0])
    if op == "land":
        return land(k[0], k[1])
    if op == "lor":
        return lor(k[0], k[1])
    if op == "ite":
        return ite(k[0], k[1], k[2])
    if op in ("umulh", "smulh"):
        return mulh(op, k[0], k[1])
    return X(op, tuple(k), w)


_SPECIAL = (0, 1, 2, 3, 5, 7, 0xFF, 0x7F, 0x80, -1, -2, -3, 0x7FFFFFFF, 0x80000000, 0xFFFFFFFF, 0x100,
            0x7FFFFFFFFFFFFFFF, 0x8000000000000000, 10, 100)


class Env:
    """One assignment of every input: each symbol and each loaded address gets a value drawn
    from its name and the seed (special values first, then random words)."""

    def __init__(self, seed: int, fixed: dict[str, int] | None = None, extra: tuple[int, ...] = ()):
        self.seed = seed
        self.fixed = dict(fixed or {})
        self.extra = extra  # constants the path's conditions compare against, and their neighbours
        self.memo: dict = {}

    def sym(self, name: str, w: int) -> int:
        if name in self.fixed:
            return self.fixed[name] & mask(w)
        h = zlib.crc32(f"{name}/{self.seed}".encode())
        if self.seed < 24:
            v = _SPECIAL[(h + self.seed) % len(_SPECIAL)]
        elif self.extra and self.seed % 2 == 0:
            v = self.extra[_mix(h) % len(self.extra)]
        else:
            v = _mix(h)
            if h % 3 == 0:  # small numbers, both signs: loop bounds, lengths, opcodes
                v = v % 128 - 64
        return v & mask(w)

    def load(self, addr: int, nbytes: int) -> int:
        return self.sym(f"[{addr:#x}]", nbytes * 8)


def ev(x: X, env: Env) -> int:
    got = env.memo.get(x)
    if got is not None:
        return got
    op, a, w = x.op, x.a, x.w
    m = mask(w)
    if op == "c":
        v = a[0]
    elif op == "s":
        v = env.sym(a[0], w)
    elif op == "ld":
        v = env.load(ev(a[0], env), a[1])
    elif op == "lin":
        v = a[0] + sum(ev(t, env) * c for t, c in a[1])
    elif op in ("and", "or", "xor", "mul"):
        p, q = ev(a[0], env), ev(a[1], env)
        v = {"and": p & q, "or": p | q, "xor": p ^ q, "mul": p * q}[op]
    elif op in ("shl", "lshr", "ashr"):
        p, n = ev(a[0], env), ev(a[1], env) & (w - 1 if w in (32, 64) else 31)
        v = p << n if op == "shl" else (p >> n if op == "lshr" else signed(p, w) >> n)
    elif op in ("udiv", "urem", "sdiv", "srem"):
        p, q = ev(a[0], env), ev(a[1], env)
        if q == 0:
            v = 0
        elif op[0] == "u":
            v = p // q if op == "udiv" else p % q
        else:
            sp, sq = signed(p, w), signed(q, w)
            qt = abs(sp) // abs(sq) * (1 if (sp < 0) == (sq < 0) else -1)
            v = qt if op == "sdiv" else sp - qt * sq
    elif op == "not":
        v = ~ev(a[0], env)
    elif op == "zext":
        v = ev(a[0], env)
    elif op == "sext":
        v = signed(ev(a[0], env), a[0].w)
    elif op == "trunc":
        v = ev(a[0], env)
    elif op in ("eq", "ne", "ult", "ule", "slt", "sle"):
        v = int(_cmp(op, ev(a[0], env), ev(a[1], env), a[0].w))
    elif op == "lnot":
        v = 1 - ev(a[0], env)
    elif op == "land":
        v = ev(a[0], env) & ev(a[1], env)
    elif op == "lor":
        v = ev(a[0], env) | ev(a[1], env)
    elif op == "ite":
        v = ev(a[1], env) if ev(a[0], env) else ev(a[2], env)
    elif op == "umulh":
        v = ev(a[0], env) * ev(a[1], env) >> w
    elif op == "smulh":
        v = signed(ev(a[0], env), w) * signed(ev(a[1], env), w) >> w
    else:
        raise ValueError(op)
    v &= m
    env.memo[x] = v
    return v


def _consts(x: X, out: set[int]) -> None:
    for k in _walk(x):  # each shared node once: a graph's tree form can be exponentially large
        if k.op == "c":
            out.add(signed(k.a[0], k.w) if k.w > 1 else k.a[0])
        elif k.op == "lin":
            out.add(signed(k.a[0], k.w))
            out.update(-signed(k.a[0], k.w) // max(1, abs(signed(c, k.w))) for _, c in k.a[1])


def _mix(h: int) -> int:
    """splitmix64 of h: a well-spread 64-bit word, much cheaper than seeding a Random."""
    z = (h + 0x9E3779B97F4A7C15) & 0xFFFFFFFFFFFFFFFF
    z = ((z ^ (z >> 30)) * 0xBF58476D1CE4E5B9) & 0xFFFFFFFFFFFFFFFF
    z = ((z ^ (z >> 27)) * 0x94D049BB133111EB) & 0xFFFFFFFFFFFFFFFF
    return z ^ (z >> 31)


_SAMPLES: dict = {}


def envs(n: int = 96, cond: list[X] | None = None, fixed: dict | None = None, tries: int = 2000):
    """Up to n assignments under which every condition in cond holds. Gives up after `tries`
    seeds, or after 400 with none found (a condition the sampler cannot satisfy)."""
    key = (tuple(cond or ()), n, tuple(sorted((fixed or {}).items())))
    got = _SAMPLES.get(key)
    if got is None:
        got = []
        consts: set[int] = set()
        for c in cond or ():
            _consts(c, consts)
        extra = tuple(sorted({v + d for v in consts for d in (-1, 0, 1)}))
        for seed in range(tries):
            if not got and seed >= 400:
                break
            e = Env(seed, fixed, extra)
            if all(ev(c, e) for c in cond or ()):
                got.append(e)
                if len(got) >= n:
                    break
        if len(_SAMPLES) > 256:
            _SAMPLES.clear()
        _SAMPLES[key] = got
    yield from got


def satisfiable(cond: list[X], fixed: dict | None = None) -> Env | None:
    return next(envs(1, cond, fixed), None)


# ---------------------------------------------------------------------------------- opaque predicates
# Sampling cannot tell "false on every input" from "true on inputs the sampler did not draw":
# (x >> 8) == 2 holds only for 512..767, and n + n/2 + 1 == 0 (an overflow check in /usr/bin/sort)
# only for one value; neither the special values, the condition's constants nor random words hit
# them, and both branches were pruned as opaque predicates, with the code behind them. A branch is
# pruned only when exhausting the low bits its condition can depend on proves it dead (decide()).
PROVE_BITS = 14  # at most 2**14 assignments are enumerated for a proof
_NEVER: weakref.WeakKeyDictionary = weakref.WeakKeyDictionary()  # condition -> Executor.never's answer


def _amount(x: X) -> int | None:
    """The constant shift amount of a shift node, as ev() applies it."""
    if x.a[1].op != "c":
        return None
    return x.a[1].a[0] & (x.w - 1 if x.w in (32, 64) else 31)


def _need(x: X, k: int, need: dict, seen: dict) -> bool:
    """Record in `need` how many low bits of each leaf (symbol or load) fix the low k bits of x.
    False when x is not built from operations whose low bits depend only on their operands' low
    bits (add, multiply, and/or/xor/not, constant shifts, width changes, remainder by 2**j)."""
    k = min(k, x.w)
    if k <= 0 or seen.get(x, 0) >= k:
        return True
    seen[x] = k
    op = x.op
    if op == "c":
        return True
    if op in ("s", "ld"):
        need[x] = max(need.get(x, 0), k)
        return True
    if op == "lin":
        return all(_need(t, k, need, seen) for t, _ in x.a[1])
    if op in ("and", "or", "xor", "mul"):
        return _need(x.a[0], k, need, seen) and _need(x.a[1], k, need, seen)
    if op in ("not", "zext", "sext", "trunc"):
        return _need(x.a[0], k, need, seen)
    if op in ("shl", "lshr", "ashr"):
        n = _amount(x)
        if n is None:
            return False
        return _need(x.a[0], k - n if op == "shl" else min(k + n, x.w), need, seen)
    if op == "urem" and x.a[1].op == "c" and x.a[1].a[0] and x.a[1].a[0] & (x.a[1].a[0] - 1) == 0:
        return _need(x.a[0], min(k, x.a[1].a[0].bit_length() - 1), need, seen)
    return False


def _top(x: X, memo: dict) -> int:
    """A bound on x's width in use: every bit from this position up is zero on every input."""
    got = memo.get(x)
    if got is not None:
        return got
    op, w = x.op, x.w
    if op == "c":
        r = x.a[0].bit_length()
    elif op == "and":
        r = min(_top(x.a[0], memo), _top(x.a[1], memo))
    elif op in ("or", "xor"):
        r = max(_top(x.a[0], memo), _top(x.a[1], memo))
    elif op == "zext":
        r = min(x.a[0].w, _top(x.a[0], memo))
    elif op == "trunc":
        r = min(w, _top(x.a[0], memo))
    elif op == "lshr" and _amount(x) is not None:
        r = max(0, _top(x.a[0], memo) - _amount(x))
    elif op == "urem" and x.a[1].op == "c" and x.a[1].a[0]:
        r = (x.a[1].a[0] - 1).bit_length()
    elif op == "ite":
        r = max(_top(x.a[1], memo), _top(x.a[2], memo))
    elif op == "lin" and x.a[0] == 0 and len(x.a[1]) == 2:
        # (u | v) - u is v & ~u, and u - (u & v) is u & ~v: the subtraction form instruction
        # substitution gives an AND, whose result is no wider than the operand it masks
        r = w
        (p, cp), (q, cq) = x.a[1]
        for big, cb, small, cs in ((p, cp, q, cq), (q, cq, p, cp)):
            if signed(cb, w) == 1 and signed(cs, w) == -1:
                if big.op == "or" and small in big.a:
                    r = _top(big.a[1] if big.a[0] is small else big.a[0], memo)
                elif small.op == "and" and big in small.a:
                    r = _top(big, memo)
    elif w == 1:
        r = 1
    else:
        r = w
    memo[x] = r = min(r, w)
    return r


def _low_values(xs: list[X], k: int):
    """The low k bits of each expression in xs under every assignment of the leaf bits they depend
    on, or None when they are not of that kind or the assignments are too many to list."""
    need: dict = {}
    seen: dict = {}
    if not all(_need(x, k, need, seen) for x in xs):
        return None
    if sum(need.values()) > PROVE_BITS:
        return None
    leaves = list(need)
    m = mask(k)

    def gen():
        for vals in itertools.product(*(range(1 << need[lf]) for lf in leaves)):
            e = Env(0)
            e.memo = dict(zip(leaves, vals))
            yield tuple(ev(x, e) & m for x in xs)
    return gen()


def decide(c: X) -> frozenset | None:
    """The truth values condition c can take, by exhaustion: frozenset({0}) is a proof that c is
    false on every input. None when c is outside what this can settle. Sound, unlike sampling: only
    the low bits a value can depend on are listed, and all of them are."""
    op = c.op
    if op == "c":
        return frozenset({c.a[0] & 1})
    if op == "lnot":
        d = decide(c.a[0])
        return None if d is None else frozenset(1 - v for v in d)
    if op in ("land", "lor"):
        da, db = decide(c.a[0]), decide(c.a[1])
        dead = frozenset({0 if op == "land" else 1})
        if da == dead or db == dead or c.a[0] is lnot(c.a[1]):  # p and not p; p or not p
            return dead
        if da is None or db is None:
            return None
        return frozenset((p & q) if op == "land" else (p | q) for p in da for q in db)
    if op not in ("eq", "ne", "ult", "ule", "slt", "sle"):
        return None
    a, b = c.a
    tops: dict = {}
    k = max(_top(a, tops), _top(b, tops))
    if k <= 12 and (op in ("eq", "ne") or k < a.w):  # both sides fit in k bits: the compare is exact there
        vals = _low_values([a, b], k)
        if vals is not None:
            return frozenset(int(_cmp(op, p, q, a.w)) for p, q in vals)
    if op in ("eq", "ne"):  # values whose low bits always differ are never equal (7*y*y - 1 == x*x fails mod 8)
        for k in (1, 2, 3, 4, 6, 8):
            vals = _low_values([a, b], min(k, a.w))
            if vals is None:
                break
            if all(p != q for p, q in vals):
                return frozenset({0 if op == "eq" else 1})
    return None


MAX_DEPTH = 160  # a value nested deeper becomes unknown: recursion over it would pass Python's limit,
# and only obfuscation (long mixed boolean-arithmetic chains in one block) builds such values
SHOW_MAX = 512  # longer renderings become a digest: text of a shared expression graph grows exponentially


def _digest(x: X) -> int:
    """A run-independent 32-bit digest of an expression's structure (str hashes are salted per
    process, so hash() would order terms differently from run to run). Linear in the graph."""
    if x._d is None:
        parts = [x.op, str(x.w)]
        for k in x.a:
            if isinstance(k, X):
                parts.append(f"#{_digest(k):08x}")
            elif isinstance(k, tuple):
                parts.append(",".join(f"#{_digest(t):08x}:{c}" if isinstance(t, X) else repr(t) for t, c in k))
            else:
                parts.append(repr(k))
        x._d = zlib.crc32("|".join(parts).encode())
    return x._d


def show(x: X) -> str:
    if x._s is not None:
        return x._s
    x._s = s = _show(x)
    if len(s) > SHOW_MAX:
        x._s = s = f"<{x.w}-bit expression #{_digest(x):08x}>"
    return s


def _show(x: X) -> str:
    op, a, w = x.op, x.a, x.w
    if op == "c":
        v = signed(a[0], w) if w > 1 else a[0]
        s = f"{v:#x}" if abs(v) > 9 else str(v)
    elif op == "s":
        s = a[0]
    elif op == "ld":
        s = f"[{show(a[0])}]"
    elif op == "lin":
        parts = []
        for t, c in a[1]:
            sc = signed(c, w)
            ts = show(t)
            if t.op not in ("s", "ld", "c", "zext") and not (t.op == "trunc" and t.a[0].op == "s"):
                ts = f"({ts})"
            parts.append(("-" if sc < 0 else "+", ts if abs(sc) == 1 else f"{ts}*{abs(sc)}"))
        k = signed(a[0], w)
        if k:
            parts.append(("-" if k < 0 else "+", f"{abs(k):#x}" if abs(k) > 9 else str(abs(k))))
        s = ("-" if parts[0][0] == "-" else "") + parts[0][1] + "".join(f"{p}{v}" for p, v in parts[1:])
    elif op == "trunc" and a[0].op == "s" and a[0].a[0].endswith("0") and a[0].a[0][:-1] in GPR64 and w in (8, 16, 32):
        s = _subname(a[0].a[0][:-1], w) + "0"
    elif op in ("zext", "sext", "trunc"):
        s = show(a[0]) if op == "zext" else f"{op}{w}({show(a[0])})"
    elif op in ("eq", "ne", "ult", "ule", "slt", "sle"):
        sym = {"eq": "==", "ne": "!=", "ult": "<u", "ule": "<=u", "slt": "<", "sle": "<="}[op]
        s = f"{_paren(a[0])} {sym} {_paren(a[1])}"
    elif op == "lnot":
        s = f"not ({show(a[0])})"
    elif op in ("land", "lor"):
        s = f"({show(a[0])}) {'and' if op == 'land' else 'or'} ({show(a[1])})"
    elif op == "ite":
        s = f"({show(a[1])} if {show(a[0])} else {show(a[2])})"
    elif op == "not":
        s = f"~{_paren(a[0])}"
    else:
        sym = {"and": "&", "or": "|", "xor": "^", "mul": "*", "shl": "<<", "lshr": ">>u", "ashr": ">>",
               "udiv": "/u", "sdiv": "/", "urem": "%u", "srem": "%"}.get(op, op)
        s = f"{_paren(a[0])} {sym} {_paren(a[1])}"
    return s


def _paren(x: X) -> str:
    s = show(x)
    return f"({s})" if x.op in ("lin", "and", "or", "xor", "mul", "shl", "lshr", "ashr", "ite") and " " in s \
        or (x.op == "lin") else s


def _subname(fam: str, w: int) -> str:
    if fam.startswith("r") and fam[1:].isdigit():
        return fam + {32: "d", 16: "w", 8: "b"}[w]
    base = fam[1:]
    if w == 32:
        return "e" + base
    if w == 16:
        return base
    return {"ax": "al", "cx": "cl", "dx": "dl", "bx": "bl", "sp": "spl", "bp": "bpl", "si": "sil", "di": "dil"}[base]


# ---------------------------------------------------------------------------------- execution
def win64(binary) -> bool:
    """The Microsoft x64 convention: a 64-bit PE image or COFF object (Binary.format is "PE32+" or
    "COFF"). This used to test for the string "pe", which no loader writes, so Windows code was read
    with the System V registers: sleep and exit arguments from rdi, rdi and rsi lost across calls."""
    return getattr(binary, "bitness", 64) == 64 and getattr(binary, "format", "") in ("PE32+", "COFF")


@dataclass
class Call:
    site: int
    target: int | None
    name: str | None
    args: list[X]
    ret: X
    cond: tuple[X, ...]
    noreturn: bool = False
    n: int = 0  # the path's step count at the call: orders calls against register writes
    regs: dict | None = None  # every register as the call is made (before the call clobbers any)


@dataclass
class Path:
    end: str  # ret, exit, stop, cap, tail, unknown
    addr: int  # where it ended
    cond: list[X]
    regs: dict[str, X]
    calls: list[Call]
    derefs: list[tuple[int, X, int, str]]  # (instruction, address, bytes, "r" or "w")
    writes: list[tuple[int, str, X, int]]  # (instruction, register family, value written, step)
    trace: list[int]
    ret: X | None = None
    unmodelled: list[str] = field(default_factory=list)
    stored: list[tuple[int, X, X]] = field(default_factory=list)  # (instruction, address, value) of each store
    later: dict[X, X] = field(default_factory=dict)  # a value read after memory changed -> the place (placed())


def placed(v: X, later: dict[X, X]) -> tuple[X, bool]:
    """(v with each value read after a change written as the place it was read from, whether there was one). v as
    it is when that would write two readings of one place alike."""
    out, had = v, False
    for _ in range(4):  # a place may itself be named by such a value: [[a]+8]
        put = {k: later[k] for k in _walk(out) if k in later}
        if not put:
            return out, had
        if len(set(put.values())) < len(put) or any(k in _walk(out) for k in put.values()):
            break
        out, had = subst(out, put), True
    return v, False


def stack_base(a: X) -> tuple[X, int, bool] | None:
    """(base, offset, exact) when a is an address in this function's frame: base is the stack pointer on
    entry, or that rounded down to an alignment; exact is False when something else is added (an index). What was
    loaded from the frame is no such address (32-bit code reads its arguments there)."""
    c, terms = _lin_parts(a)
    for t, k in terms.items():
        if k == 1 and t.syms() == {"rsp0"} and not any(x.op == "ld" for x in _walk(t)):
            return t, signed(c, a.w), len(terms) == 1
    return None


class _State:
    """given: whether the function gave away an address in its own frame (stored it, or passed it to a call).
    read: address -> how many stores and calls had happened when it was last read. lost: how many of the calls
    may have written memory. later: the name given to a value read after such a change -> the place it was read
    from; one table for all paths of a run."""
    __slots__ = ("regs", "mem", "flags", "cond", "visits", "calls", "derefs", "writes", "trace", "unk", "n", "stored",
                 "given", "read", "lost", "down", "later")

    def copy(self) -> "_State":
        s = _State()
        s.regs, s.mem, s.flags = dict(self.regs), list(self.mem), self.flags
        s.cond, s.visits, s.calls = list(self.cond), dict(self.visits), list(self.calls)
        s.derefs, s.writes, s.trace, s.unk, s.n = list(self.derefs), list(self.writes), list(self.trace), \
            list(self.unk), self.n
        s.stored = list(self.stored)
        s.given, s.read, s.lost, s.down = self.given, dict(self.read), self.lost, self.down
        s.later = self.later
        return s


KERNEL = ("syscall", "sysenter", "int")


def hidden_write(code) -> bool:
    """Whether an instruction the executor does not model writes memory beyond what its first operand says: through
    rdi (movs, stos, ins, maskmovdqu), at many addresses (vpscatter), an unknown size (xsave), or the kernel."""
    if _MN.get(code.mnemonic) in KERNEL:
        return True
    if not any(m.access in _WRITES for m in _INFO.info(code).used_memory()):
        return False
    plain = code.op_count and code.op_kind(0) == ix.OpKind.MEMORY and not code.is_vsib
    return not plain or not ix.MemorySizeInfo(code.memory_size).size


class Executor:
    """Paths through code of one binary. `run(start)` follows every branch from start."""
    dated = False  # a subclass that names every read by its instruction needs no check for a second one

    def __init__(self, binary, max_paths: int = 256, visits: int = 2, max_steps: int = 4000,
                 budget: int = 200_000):
        self.b = binary
        self.bits = binary.bitness
        self.max_paths, self.visits, self.max_steps, self.budget = max_paths, visits, max_steps, budget
        self.win = win64(binary)
        self.saved = set(GPR64) - set(CALLER_SAVED_WIN if self.win else CALLER_SAVED)  # a call leaves these as they were
        self._dec: dict[int, object] = {}
        self._fresh = 0
        self.caught = getattr(binary, "caught", lambda a: False)
        self._smashed: dict[int, bool] = {}  # smashed(), by address
        self._errno: set[str] = set()  # the results of calls that give the address of errno
        self._thunk = getattr(binary, "_pc_thunk_reg", lambda a: None)
        names = binary.plt_names() if hasattr(binary, "plt_names") else {}
        self._plt = dict(names or {})
        self.tables = binary.jump_tables()
        self._flat: dict[tuple[int, int], frozenset[int]] = {}
        self.opaque: dict[int, int] = {}  # branch address -> the successor kept (an opaque predicate)

    # ---------------------------------------------------------------- helpers
    def name(self, target: int | None) -> str | None:
        if target is None:
            return None
        if target in self._plt:
            return self._plt[target]
        n = self.b.name_of(target)
        return n.split("@")[0] if n else f"sub_{target:x}"

    def indirect(self, at: int) -> str | None:
        """The function an indirect call reaches, when code proves it (callees.py)."""
        if not hasattr(self.b, "got_names"):
            return None
        from . import callees
        c = callees.at(self.b, at)
        return c.name if c else None

    def linked(self, ins) -> str | None:
        """In an object file, the outside symbol the linker puts into this instruction: its target is not in it."""
        names = getattr(self.b, "reloc_names", None)
        return next((names[a] for a in range(ins.ip, ins.next_ip) if a in names), None) if names else None

    def starts(self, t: int) -> str | None:
        """The name of the function or import stub that starts at t; None for a start that is only a guess."""
        if t in self._plt:
            return self._plt[t]
        if not hasattr(self.b, "sweep"):
            return None
        from .inventory import function_starting
        f = function_starting(self.b, t)
        return f.name if f is not None and f.source not in ("after-padding", "data-pointer", "pointer") else None

    def leaves(self, t: int) -> bool:
        """Whether a jump to t, outside the function, hands over to another one. Not so for the part of a function
        that a compiler moved away (foo.cold), nor for a jump back out of it: there the path goes on."""
        name = self.starts(t)
        return name is not None and ".cold" not in name

    def never_returns(self, target: int | None, name: str | None) -> bool:
        if (name or "").lstrip("_") in _NORET:
            return True
        if target is None or target in self._plt or not hasattr(self.b, "sweep"):
            return False
        from .morefacts import no_return
        return target in no_return(self.b)

    def smashed(self, t: int) -> bool:
        """Whether all the code at t does is report a changed stack canary. No path is followed there: whether one
        overwrote the canary is not known after a store through an index, and no correct program does."""
        if t not in self._smashed:
            ins = self.fetch(t)
            while ins is not None and _MN.get(ins.mnemonic) in ("nop", "endbr64", "endbr32"):
                ins = self.fetch(ins.next_ip)
            name = None
            if ins is not None and ins.flow_control in _CALLS:
                name = self.linked(ins) or (self.name(ins.near_branch_target)
                                            if ins.flow_control == ix.FlowControl.CALL else self.indirect(ins.ip))
            self._smashed[t] = (name or "").split("@")[0].lstrip("_") in ("stack_chk_fail", "stack_chk_fail_local")
        return self._smashed[t]

    def fetch(self, pc: int):
        ins = self._dec.get(pc)
        if ins is None:
            sec = self.b.section_for(pc)
            if sec is None or not sec.exec or sec.nobits:
                return None
            if hasattr(self.b, "machine"):
                ins = self.b.machine(pc)
            else:
                ins = next(iter(ix.Decoder(self.bits, self.b.read(pc, 15), ip=pc)))
            if ins is None or ins.code == ix.Code.INVALID:
                return None
            self._dec[pc] = ins
        return ins

    def fresh(self, why: str, w: int = 64) -> X:
        self._fresh += 1
        return S(f"?{why}#{self._fresh}", w)

    def entry_state(self) -> _State:
        s = _State()
        s.regs = {r: S(r + "0") for r in GPR64}
        s.mem, s.flags, s.cond, s.visits, s.calls = [], None, [], {}, []
        s.derefs, s.writes, s.trace, s.unk, s.n = [], [], [], [], 0
        s.stored = []
        s.given, s.read, s.lost, s.down, s.later = False, {}, 0, False, {}
        return s

    def getr(self, s: _State, reg) -> X:
        info = ix.RegisterInfo(reg)
        fam = _REGNAME.get(info.full_register)
        if fam not in s.regs:
            return self.fresh(_REGNAME.get(reg, "reg"), info.size * 8)
        v = s.regs[fam]
        if reg in _HIGH8:
            return trunc(shift("lshr", v, C(8, 64)), 8)
        return trunc(v, info.size * 8)

    def setr(self, s: _State, reg, v: X, addr: int = 0) -> None:
        info = ix.RegisterInfo(reg)
        fam = _REGNAME.get(info.full_register)
        if fam not in s.regs:
            return
        size = info.size * 8
        old = s.regs[fam]
        if reg in _HIGH8:
            new = bitop("or", bitop("and", old, C(~0xFF00, 64)), mul(ext("zext", trunc(v, 8), 64), C(256, 64)))
        elif size >= 32:
            new = ext("zext", trunc(v, size), 64)
        else:
            new = bitop("or", bitop("and", old, C(~mask(size), 64)), ext("zext", trunc(v, size), 64))
        if new.depth > MAX_DEPTH:
            new = self.fresh(f"deep {fam}")  # see MAX_DEPTH
        s.regs[fam] = new
        s.writes.append((addr, fam, trunc(v, size) if size < 64 else v, s.n))

    def addr_of(self, s: _State, ins) -> X:
        w = self.bits
        if ins.memory_segment in (ix.Register.FS, ix.Register.GS):
            seg = "fs" if ins.memory_segment == ix.Register.FS else "gs"
            return S(f"{seg}:{ins.memory_displacement:#x}", w)  # thread block: an input of its own
        if ins.is_ip_rel_memory_operand:
            return C(ins.ip_rel_memory_address, w)
        a = C(ins.memory_displacement, w)
        if ins.memory_base != ix.Register.NONE:
            a = add(a, trunc(self.getr(s, ins.memory_base), w))
        if ins.memory_index != ix.Register.NONE:
            a = add(a, mul(trunc(self.getr(s, ins.memory_index), w), C(ins.memory_index_scale, w)))
        return a

    def load(self, s: _State, a: X, nbytes: int, at: int) -> X:
        s.derefs.append((at, a, nbytes, "r"))
        if a.op == "s" and ":" in a.a[0]:  # fs:[0x28] and other thread-block slots
            return S(f"{a.a[0]}", nbytes * 8)
        for sa, sn, sv in reversed(s.mem):
            if sa == a:
                if sn == nbytes and sv.w == nbytes * 8:
                    return sv
                if sn > nbytes and sv.w == sn * 8:
                    return trunc(sv, nbytes * 8)
                return self.fresh("partial", nbytes * 8)
            off = apart(a, sa)  # same base, other offset: overlap?
            if off is not None and -nbytes < off < sn:
                return self.fresh("overlap", nbytes * 8)
        if a.op == "c" and a.a[0] not in getattr(self.b, "got_names", {}):  # the loader fills an import's slot
            sec = self.b.section_for(a.a[0])
            if sec is not None and not sec.nobits and "w" not in (sec.flags or "").lower():
                raw = self.b.read(a.a[0], nbytes)
                if len(raw) == nbytes:
                    return C(int.from_bytes(raw, "little"), nbytes * 8)
        if not self.dated:
            # `[a]` names what is at a. Read again after a call or a store that may have changed it, it is
            # another value: `old = s->n; grow(s); return s->n - old` does not return 0
            n = s.read.get(a)
            s.read[a] = (len(s.stored), s.lost)
            if n is not None and (n[1] != s.lost and self._reachable(s, a) or
                                  any(self._meets(s, a, nbytes, sa, sv.w // 8) for _, sa, sv in s.stored[n[0]:])):
                return self._later(s, "read again", a, nbytes)
        return Ld(a, nbytes)

    def _later(self, s: _State, why: str, a: X, nbytes: int) -> X:
        """What is at a after it may have changed: a value of its own. s.later has the place, to say it in words."""
        v = self.fresh(why, nbytes * 8)
        s.later[v] = Ld(a, nbytes)
        return v

    def _reachable(self, s: _State, a: X) -> bool:
        """Whether code outside the function, or a store through a pointer, may change what is at a: all of memory
        but this function's own frame, and that too once an address in it is given away: how large the object there
        is, or whether the address is that of its first byte (`&c.node`), the code does not say."""
        return s.given or stack_base(a) is None

    def _meets(self, s: _State, a: X, na: int, b: X, nb: int) -> bool:
        """Whether na bytes at a and nb bytes at b may have one in common."""
        off = apart(a, b)
        if off is not None:
            return -na < off < nb
        sa, sb = stack_base(a), stack_base(b)
        if sa is not None and sb is not None:
            return True
        if sb is not None:
            return self._reachable(s, b)  # a push, a local variable: only a pointer to it given away leads there
        return sa is None or self._reachable(s, a)

    def _forget(self, s: _State, at: int, a: X | None = None, nbytes: int = 0) -> None:
        """Memory may have changed: at a (a store through a pointer) or, with none, wherever other code can write
        (a call). What was stored there is unknown from here on. A saved register stays: no correct program
        changes one, whatever address it is above."""
        mem = []
        for e in s.mem:
            sa, sn, sv = e
            if a is not None:
                hit = apart(sa, a) is None and self._meets(s, sa, sn, a, nbytes)
            else:
                hit = self._reachable(s, sa) and not (stack_base(sa) and (
                    sv.op == "s" and sv.a[0][:-1] in self.saved or any(n.startswith(("fs:", "gs:")) for n in sv.syms())))
            mem.append((sa, sn, self._later(s, f"changed@{at:#x}", sa, sv.w // 8)) if hit and (
                not sv.opaque or sv in s.later) else e)
        s.mem = mem

    def _give(self, s: _State, v: X) -> None:
        """v is seen by other code from here on: when it is an address in the function's frame, what lies there may change."""
        s.given = s.given or v.w >= 32 and not v.opaque and stack_base(v) is not None

    def _outside(self, s: _State, at: int, args: list[X]) -> None:
        """Code that is not followed runs here, with these arguments, and may write memory."""
        for v in args:
            self._give(s, v)
        s.lost += 1
        self._forget(s, at)

    def store(self, s: _State, a: X, nbytes: int, v: X, at: int) -> None:
        if v.depth > MAX_DEPTH:
            v = self.fresh("deep store", v.w)
        s.derefs.append((at, a, nbytes, "w"))
        self._give(s, v)
        self._forget(s, at, a, nbytes)
        s.mem = [e for e in s.mem if e[0] != a or e[1] > nbytes]  # of a wider one the rest is still there
        s.mem.append((a, nbytes, trunc(v, nbytes * 8)))
        s.stored.append((at, a, v))

    def width(self, ins, i: int) -> int:
        k = ins.op_kind(i)
        if k == ix.OpKind.REGISTER:
            return ix.RegisterInfo(ins.op_register(i)).size * 8
        if k == ix.OpKind.MEMORY:
            return ix.MemorySizeInfo(ins.memory_size).size * 8
        return 0

    def get(self, s: _State, ins, i: int, w: int) -> X:
        k = ins.op_kind(i)
        if k == ix.OpKind.REGISTER:
            return trunc(self.getr(s, ins.op_register(i)), w) if w else self.getr(s, ins.op_register(i))
        if k == ix.OpKind.MEMORY:
            nb = ix.MemorySizeInfo(ins.memory_size).size
            return self.load(s, self.addr_of(s, ins), nb, ins.ip)
        if k in _IMM:
            return C(ins.immediate(i), w or self.bits)
        if k in _BRANCH:
            return C(ins.near_branch_target, self.bits)
        return self.fresh("operand", w or 64)

    def put(self, s: _State, ins, i: int, v: X) -> None:
        k = ins.op_kind(i)
        if k == ix.OpKind.REGISTER:
            self.setr(s, ins.op_register(i), v, ins.ip)
        elif k == ix.OpKind.MEMORY:
            nb = ix.MemorySizeInfo(ins.memory_size).size
            self.store(s, self.addr_of(s, ins), nb, v, ins.ip)

    def cond(self, s: _State, cc: str) -> X:
        f = s.flags
        if f is None:
            return self.fresh("flags", 1)
        kind, a, b, r = f
        w = r.w
        zero = C(0, w)
        if kind == "sub":
            t = {"e": cmp("eq", a, b), "ne": lnot(cmp("eq", a, b)), "b": cmp("ult", a, b),
                 "ae": lnot(cmp("ult", a, b)), "be": cmp("ule", a, b), "a": lnot(cmp("ule", a, b)),
                 "l": cmp("slt", a, b), "ge": lnot(cmp("slt", a, b)), "le": cmp("sle", a, b),
                 "g": lnot(cmp("sle", a, b)), "s": cmp("slt", r, zero), "ns": lnot(cmp("slt", r, zero))}
        elif kind == "logic":  # and, or, xor, test: CF = OF = 0
            t = {"e": cmp("eq", r, zero), "ne": lnot(cmp("eq", r, zero)), "s": cmp("slt", r, zero),
                 "ns": lnot(cmp("slt", r, zero)), "l": cmp("slt", r, zero), "ge": lnot(cmp("slt", r, zero)),
                 "le": cmp("sle", r, zero), "g": lnot(cmp("sle", r, zero)), "b": C(0, 1), "ae": C(1, 1),
                 "be": cmp("eq", r, zero), "a": lnot(cmp("eq", r, zero))}
        else:  # the result is known, the carry and overflow are not
            t = {"e": cmp("eq", r, zero), "ne": lnot(cmp("eq", r, zero)), "s": cmp("slt", r, zero),
                 "ns": lnot(cmp("slt", r, zero))}
        got = t.get(cc)
        return got if got is not None else self.fresh("flags", 1)

    # ---------------------------------------------------------------- flattening
    def flat_ids(self, lo: int, hi: int) -> frozenset[int]:
        """State constants of a flattened function: 32-bit immediates that the code both moves
        into a register or memory and compares against. Flattening (OLLVM and its descendants)
        gives every block a random id, stores the next block's id in a state variable and
        dispatches on it through a compare tree; ordinary code rarely moves and compares the same
        large constants. Empty unless at least three such constants are found."""
        key = (lo, hi)
        if key in self._flat:
            return self._flat[key]
        moved, compared = set(), set()
        if hi - lo <= 0x40000:
            raw = self.b.read(lo, hi - lo) or b""
            for ins in ix.Decoder(self.bits, raw, ip=lo):
                if ins.code == ix.Code.INVALID or ins.op_count < 2 or ins.op1_kind not in _IMM:
                    continue
                v = ins.immediate(1) & 0xFFFFFFFF
                if not 0x10000 <= v <= 0xFFFF0000:
                    continue
                mn = _MN.get(ins.mnemonic)
                if mn == "mov":
                    moved.add(v)
                elif mn in ("cmp", "sub"):
                    compared.add(v)
        ids = moved & compared
        out = frozenset(ids) if len(ids) >= 3 else frozenset()
        self._flat[key] = out
        return out

    @staticmethod
    def never(c: X) -> bool:
        """Is branch condition c false on every input? True only with a proof (decide()). Only asked
        of conditions built from small constants (|k| <= 255) with a nonlinear operation, the shape
        of opaque predicates such as x*(x+1) & 1 != 0 or (x*x) % 4 == 2, which keeps the proof search
        off ordinary compares; linear tests are left to constant folding."""
        nodes, seen, todo = [], set(), [c]
        while todo:  # every node, but not the address inside a load: where a value is read from
            k = todo.pop()  # is not a constant it is tested against
            if id(k) not in seen:
                seen.add(id(k))
                nodes.append(k)
                if k.op != "ld":
                    todo.extend(_kids(k))
        for k in nodes:
            if k.op == "c" and abs(signed(k.a[0], k.w) if k.w > 1 else k.a[0]) > 255:
                return False
            if k.op == "lin" and (abs(signed(k.a[0], k.w)) > 255
                                  or any(abs(signed(m, k.w)) > 255 for _, m in k.a[1])):
                return False
        if not any(k.op in ("mul", "and", "or", "xor", "shl", "urem", "srem", "lshr", "ashr") for k in nodes):
            return False  # linear: left to the ordinary constant folding
        if satisfiable([c]) is not None:
            return False  # a witness: cheaper than the proof, and most real branches end here
        got = _NEVER.get(c)
        if got is None:
            got = _NEVER[c] = decide(c) == frozenset({0})  # no witness is not a proof: see decide()
        return got

    @staticmethod
    def _settle(v: X, conds: set) -> X:
        """A two-way constant choice whose condition the path already decided is that arm."""
        ic = _ite_consts(v)
        if ic is None:
            return v
        c, a, b = ic
        if c in conds:
            return a
        if lnot(c) in conds:
            return b
        return v

    def _visit_key(self, s: _State, t: int, ids: frozenset[int]):
        """The visit-count key of a jump to t. In a flattened function the dispatcher is reached
        once per original block, so counting visits per address ends every path after two blocks.
        There, a visit is a (block, state) pair: the registers and stack slots holding a state id.
        A real loop inside the flattened code comes back to the same state and is still capped."""
        if not ids:
            return t
        conds = set(s.cond)
        st = []
        for fam, v in s.regs.items():
            v2 = self._settle(v, conds)
            if v2 is not v:
                s.regs[fam] = v = v2
            if v.op == "c" and v.a[0] & 0xFFFFFFFF in ids:
                st.append(("r", fam, v.a[0] & 0xFFFFFFFF))
        for i, (sa, sn, sv) in enumerate(s.mem):
            v2 = self._settle(sv, conds)
            if v2 is not sv:
                s.mem[i] = (sa, sn, v2)
                sv = v2
            if sv.op == "c" and sv.a[0] & 0xFFFFFFFF in ids:
                st.append(("m", hash(sa), sv.a[0] & 0xFFFFFFFF))
        return (t, frozenset(st))

    # ---------------------------------------------------------------- the run
    def run(self, start: int, lo: int | None = None, hi: int | None = None, stop=None, state: _State | None = None,
            case: dict[int, int] | None = None) -> list[Path]:
        """Every path from start (up to the caps). lo/hi: the function's range (a jump from it to another
        function is a tail call; one to code the compiler moved away, foo.cold, is followed). stop(addr, steps) -> True ends a path there ("stop"). case: {dispatch jump:
        table index}: at that indirect jump follow only that entry."""
        if lo is None:
            lo, hi = start, start + 0x100000
        work = [(start, state or self.entry_state())]
        out: list[Path] = []
        steps, tried = 0, set()
        ids = self.flat_ids(lo, hi) if hi - lo <= 0x40000 else frozenset()
        while work and len(out) < self.max_paths:
            pc, s = work.pop()
            while True:
                steps += 1
                if steps > self.budget or s.n > self.max_steps:
                    out.append(self._end(s, "cap", pc))
                    break
                if stop is not None and s.n and stop(pc, s.n):
                    out.append(self._end(s, "stop", pc))
                    break
                ins = self.fetch(pc)
                if ins is None:
                    out.append(self._end(s, "unknown", pc))
                    break
                s.trace.append(pc)
                s.n += 1
                if ins.flow_control in _CALLS and pc not in tried and self.caught(pc):
                    tried.add(pc)
                    out.append(self._end(s.copy(), "unknown", pc))  # where it goes on if it throws
                res = self.step(s, ins, lo, hi, case)
                if res is None:
                    pc = ins.next_ip
                    if ins.flow_control in _CALLS and \
                            (pc == hi or not lo <= pc < hi and self.starts(pc)):
                        # the function's code ends with a call: the compiler knew that it does not return
                        s.calls[-1].noreturn = True
                        out.append(self._end(s, "exit", ins.ip))
                        break
                    continue
                kind, nxt = res
                if kind == "end":
                    out.append(nxt)
                    break
                # branch: list of (target, condition or None)
                live = [(t, c) for t, c in nxt if c is None or c.op != "c" or c.a[0]]
                if len(live) == 2 and any(self.smashed(t) for t, _ in live):  # the stack protector's check: it holds
                    live = [(t, None) for t, _ in live if not self.smashed(t)] or live
                if len(live) == 2 and all(c is not None and c.op != "c" for _, c in live):
                    keep = [(t, c) for t, c in live if not self.never(c)]
                    if len(keep) == 1:
                        self.opaque[pc] = keep[0][0]
                        live = [(keep[0][0], None)]
                if not live:
                    out.append(self._end(s, "unknown", pc))
                    break
                for t, c in live[1:]:
                    s2 = s.copy()
                    if c is not None and c.op != "c":
                        s2.cond.append(c)
                    k = self._visit_key(s2, t, ids)
                    s2.visits[k] = s2.visits.get(k, 0) + 1
                    if s2.visits[k] <= self.visits:
                        work.append((t, s2))
                t, c = live[0]
                if c is not None and c.op != "c":
                    s.cond.append(c)
                k = self._visit_key(s, t, ids)
                s.visits[k] = s.visits.get(k, 0) + 1
                if s.visits[k] > self.visits:
                    out.append(self._end(s, "cap", t))
                    break
                pc = t
        return out

    def _end(self, s: _State, kind: str, addr: int, ret: X | None = None) -> Path:
        return Path(kind, addr, s.cond, s.regs, s.calls, s.derefs, s.writes, s.trace, ret, s.unk, s.stored, s.later)

    def _args(self, s: _State) -> list[X]:
        if self.bits == 64:
            regs = WIN64_ARGS if self.win else SYSV_ARGS
            return [s.regs[r] for r in regs]
        sp = s.regs["rsp"]
        return [self.load(s, trunc(add(sp, C(4 * k, 64)), 32), 4, 0) for k in range(4)]

    def _call(self, s: _State, ins, target: int | None, at: int) -> X:
        link = self.linked(ins)
        target = None if link else target
        name = link or (self.name(target) if target is not None else self.indirect(at))
        args = self._args(s)
        if self.bits == 32:
            s.derefs = s.derefs[:-4]  # reading the arguments is not the function using memory
        ret, chain = S(f"ret@{at:#x}"), s.regs["r10"]  # r10 leads a function inside a function (gcc) to its locals
        noret = self.never_returns(target, name)
        s.calls.append(Call(at, target, name, args, ret, tuple(s.cond), noret, s.n, dict(s.regs)))
        for r in (CALLER_SAVED_WIN if self.win else CALLER_SAVED):
            if r != "rax":
                s.regs[r] = S(f"?clobbered {r}@{at:#x}")
        s.regs["rax"] = ret
        if self.bits == 32:
            s.regs["rdx"] = S(f"?clobbered edx@{at:#x}")
        s.flags = None
        if name in ("__errno_location", "_errno", "__errno", "__error"):
            self._errno.add(ret.a[0])
        elif name not in ONLY_READS or target is not None and target not in self._plt:
            self._outside(s, at, args + ([chain] if self.bits == 64 else []))
        else:
            if name in INTO_FIRST:
                self._give(s, args[0])  # what it returns may point into it
            self._fails(s, at)
        return ret

    def _fails(self, s: _State, at: int) -> None:
        """A library call that writes no other memory may still set errno."""
        def errno(a: X) -> bool:
            return not self._errno.isdisjoint(a.syms())
        s.mem = [(a, n, self._later(s, f"changed@{at:#x}", a, n)) if errno(a) else (a, n, v) for a, n, v in s.mem]
        for a in s.read:
            if errno(a):
                s.read[a] = (s.read[a][0], -1)

    def step(self, s: _State, ins, lo: int, hi: int, case):
        """None: fall through. ("end", Path) or ("branch", [(target, condition)])."""
        mn = _MN.get(ins.mnemonic, "?")
        at = ins.ip
        w = self.width(ins, 0) if ins.op_count else 0
        nxt = ins.next_ip
        if mn in ("nop", "endbr64", "endbr32", "pause", "lfence", "mfence", "sfence") or mn.startswith("prefetch"):
            return None
        if ins.flow_control == ix.FlowControl.NEXT and self.linked(ins):  # an address the linker fills in
            self._havoc(s, ins, at, mn)
            return None
        if mn == "mov":
            self.put(s, ins, 0, self.get(s, ins, 1, w))
        elif mn in ("movzx", "movsx", "movsxd"):
            v = self.get(s, ins, 1, self.width(ins, 1))
            self.put(s, ins, 0, ext("zext" if mn == "movzx" else "sext", v, w))
        elif mn == "lea":
            a = self.addr_of(s, ins)
            self.setr(s, ins.op_register(0), trunc(a, w) if w < a.w else ext("zext", a, w), at)
        elif mn in ("add", "sub", "cmp", "and", "or", "xor", "test", "adc", "sbb"):
            a, b = self.get(s, ins, 0, w), self.get(s, ins, 1, w)
            if b.w != w:
                b = ext("sext", b, w) if b.w < w else trunc(b, w)
            if mn in ("adc", "sbb"):
                r = self.fresh(mn, w)
                s.flags = None
            elif mn == "add":
                r = add(a, b)
                s.flags = ("add", a, b, r)
            elif mn in ("sub", "cmp"):
                r = sub(a, b)
                s.flags = ("sub", a, b, r)
            else:
                r = bitop({"test": "and"}.get(mn, mn), a, b)
                s.flags = ("logic", a, b, r)
            if mn not in ("cmp", "test"):
                self.put(s, ins, 0, r)
        elif mn in ("inc", "dec"):
            a = self.get(s, ins, 0, w)
            r = add(a, C(1 if mn == "inc" else -1, w))
            s.flags = ("other", a, None, r)
            self.put(s, ins, 0, r)
        elif mn == "neg":
            a = self.get(s, ins, 0, w)
            r = neg(a)
            s.flags = ("other", a, None, r)
            self.put(s, ins, 0, r)
        elif mn == "not":
            self.put(s, ins, 0, bitop("xor", self.get(s, ins, 0, w), C(-1, w)))
        elif mn in ("shl", "sal", "shr", "sar"):
            a = self.get(s, ins, 0, w)
            n = self.get(s, ins, 1, 8) if ins.op_count > 1 else C(1, 8)
            n = ext("zext", n, w) if n.w < w else trunc(n, w)
            r = shift({"shl": "shl", "sal": "shl", "shr": "lshr", "sar": "ashr"}[mn], a, n)
            s.flags = ("other", a, None, r) if n.op == "c" and n.a[0] else None
            self.put(s, ins, 0, r)
        elif mn == "imul" and ins.op_count >= 2:
            if ins.op_count == 3:
                a, b = self.get(s, ins, 1, w), self.get(s, ins, 2, w)
            else:
                a, b = self.get(s, ins, 0, w), self.get(s, ins, 1, w)
            if b.w != w:
                b = ext("sext", b, w)
            r = mul(a, b)
            s.flags = None
            self.put(s, ins, 0, r)
        elif mn in ("imul", "mul", "div", "idiv"):  # one-operand forms through rdx:rax
            self._muldiv(s, ins, mn, w, at)
        elif mn in ("cdqe", "cwde", "cbw"):
            src, dst = {"cdqe": (32, 64), "cwde": (16, 32), "cbw": (8, 16)}[mn]
            v = ext("sext", trunc(s.regs["rax"], src), dst)
            self.setr(s, {64: ix.Register.RAX, 32: ix.Register.EAX, 16: ix.Register.AX}[dst], v, at)
        elif mn in ("cdq", "cqo", "cwd"):
            bw = {"cdq": 32, "cqo": 64, "cwd": 16}[mn]
            v = trunc(s.regs["rax"], bw)
            hi_ = shift("ashr", v, C(bw - 1, bw))
            self.setr(s, {32: ix.Register.EDX, 64: ix.Register.RDX, 16: ix.Register.DX}[bw], hi_, at)
        elif mn == "xchg":
            a, b = self.get(s, ins, 0, w), self.get(s, ins, 1, w)
            self.put(s, ins, 0, b)
            self.put(s, ins, 1, a)
        elif mn == "push":
            v = self.get(s, ins, 0, w or self.bits)
            wb = self.bits // 8
            sp = sub(s.regs["rsp"], C(wb, 64))
            s.regs["rsp"] = sp
            self.store(s, trunc(sp, self.bits), wb, ext("sext", v, self.bits) if v.w < self.bits else v, at)
            s.derefs.pop()
        elif mn == "pop":
            wb = self.bits // 8
            sp = s.regs["rsp"]
            v = self.load(s, trunc(sp, self.bits), wb, at)
            s.derefs.pop()
            s.regs["rsp"] = add(sp, C(wb, 64))
            self.put(s, ins, 0, v)
        elif mn == "leave":
            s.regs["rsp"] = s.regs["rbp"]
            wb = self.bits // 8
            v = self.load(s, trunc(s.regs["rsp"], self.bits), wb, at)
            s.derefs.pop()
            s.regs["rsp"] = add(s.regs["rsp"], C(wb, 64))
            s.regs["rbp"] = ext("zext", v, 64)
        elif mn.startswith("set") and ins.condition_code != ix.ConditionCode.NONE:
            self.put(s, ins, 0, ext("zext", self.cond(s, _CC[ins.condition_code]), 8))
        elif mn.startswith("cmov"):
            c = self.cond(s, _CC[ins.condition_code])
            self.put(s, ins, 0, ite(c, self.get(s, ins, 1, w), self.get(s, ins, 0, w)))
        elif mn == "call":
            k = ins.op_kind(0)
            target = ins.near_branch_target if k in _BRANCH else None
            if self.bits == 32 and target is not None and not self.linked(ins):  # code that asks where it is
                here = C(ins.next_ip, 32)
                if target == ins.next_ip:  # call +0; pop ebx
                    s.regs["rsp"] = sub(s.regs["rsp"], C(4, 64))
                    self.store(s, trunc(s.regs["rsp"], 32), 4, here, at)
                    s.derefs.pop()
                    return None
                reg = _REGNAME.get(ix.RegisterExt.full_register(self._thunk(target) or ix.Register.NONE))
                if reg in s.regs:  # call __x86.get_pc_thunk.bx
                    s.regs[reg] = ext("zext", here, 64)
                    return None
            ret = self._call(s, ins, target, at)
            if s.calls[-1].noreturn:
                return "end", self._end(s, "exit", at)
            del ret
        elif mn == "ret":
            if self.bits == 64:
                r = s.regs["rax"]
            else:
                r = trunc(s.regs["rax"], 32)
            return "end", self._end(s, "ret", at, r)
        elif mn == "jmp":
            k = ins.op_kind(0)
            if k in _BRANCH:
                t = ins.near_branch_target
                if self.linked(ins) or not lo <= t < hi and self.leaves(t):  # a tail call
                    self._call(s, ins, t, at)
                    if s.calls[-1].noreturn:
                        return "end", self._end(s, "exit", at)
                    return "end", self._end(s, "tail", at, s.regs["rax"])
                return "branch", [(t, None)]
            return self._ijump(s, ins, at, case)
        elif ins.flow_control == ix.FlowControl.CONDITIONAL_BRANCH:
            if self.linked(ins):
                return "end", self._end(s, "unknown", at)
            if mn in ("loop", "loope", "loopne", "jcxz", "jecxz", "jrcxz"):  # these go by rcx, not by a compare
                cw = 64 if mn == "jrcxz" else 32 if mn == "jecxz" else 16 if mn == "jcxz" else self.bits
                if mn.startswith("loop"):
                    s.regs["rcx"] = ext("zext", sub(trunc(s.regs["rcx"], cw), C(1, cw)), 64)
                c = cmp("eq", trunc(s.regs["rcx"], cw), C(0, cw))
                if mn.startswith("loop"):
                    c = lnot(c)
                    if mn != "loop":
                        c = land(c, self.cond(s, "e" if mn == "loope" else "ne"))
            else:
                c = self.cond(s, _CC[ins.condition_code])
            t = ins.near_branch_target
            return "branch", [(nxt, lnot(c)), (t, c)]
        elif ins.flow_control in (ix.FlowControl.INDIRECT_CALL,):
            self._call(s, ins, None, at)
        elif mn in ("cpuid", "rdtsc", "rdtscp", "syscall", "int", "sysenter"):
            args = [s.regs[r] for r in ("rbx", "rcx", "rdx")]
            for r in ("rax", "rbx", "rcx", "rdx"):
                s.regs[r] = S(f"?{mn}.{r}@{at:#x}")
            s.unk.append(f"{at:#x}: {mn}")
            s.flags = None
            if mn in KERNEL:  # read() and the like write where they are told to
                self._outside(s, at, [s.regs[r] for r in ("rdi", "rsi", "r10", "r8", "r9")] + args)
        elif mn in ("cld", "std"):
            s.down = mn == "std"
        elif mn in ("hlt", "ud2", "int3"):
            return "end", self._end(s, "exit", at)
        else:
            self._havoc(s, ins, at, mn)
        return None

    def _muldiv(self, s: _State, ins, mn: str, w: int, at: int) -> None:
        a = trunc(s.regs["rax"], w)
        b = self.get(s, ins, 0, w)
        dx = {64: ix.Register.RDX, 32: ix.Register.EDX, 16: ix.Register.DX}.get(w)
        ax = {64: ix.Register.RAX, 32: ix.Register.EAX, 16: ix.Register.AX}.get(w)
        if dx is None:
            self._havoc(s, ins, at, mn)
            return
        if mn in ("mul", "imul"):
            e = "zext" if mn == "mul" else "sext"
            full = mul(ext(e, a, 2 * w), ext(e, b, 2 * w))
            self.setr(s, ax, trunc(full, w), at)
            self.setr(s, dx, trunc(shift("lshr", full, C(w, 2 * w)), w), at)
        else:
            d = trunc(s.regs["rdx"], w)
            e = "zext" if mn == "div" else "sext"
            num = add(mul(ext(e, d, 2 * w), C(1 << w, 2 * w)), ext("zext", a, 2 * w))
            den = ext(e, b, 2 * w)
            q = X("udiv" if mn == "div" else "sdiv", (num, den), 2 * w)
            r = X("urem" if mn == "div" else "srem", (num, den), 2 * w)
            self.setr(s, ax, trunc(q, w), at)
            self.setr(s, dx, trunc(r, w), at)
        s.flags = None

    def _havoc(self, s: _State, ins, at: int, mn: str) -> None:
        """An instruction not modelled: whatever it writes becomes unknown, named among its operands or not
        (`rep stosq` leaves rcx at 0, moves rdi on and fills the buffer rdi pointed at)."""
        s.unk.append(f"{at:#x}: {mn}")
        info = _INFO.info(ins)
        for k in range(ins.op_count):  # an address put into a vector register goes on from there unseen
            if ins.op_kind(k) == ix.OpKind.REGISTER and info.op_access(k) not in _ONLY_WRITES and \
                    _REGNAME.get(ix.RegisterExt.full_register(ins.op_register(k))) in s.regs:
                self._give(s, self.get(s, ins, k, self.width(ins, k)))
        if ins.is_string_instruction and ins.op_count and ins.op_kind(0) in _ES_DI:
            # as many elements as rcx says under a rep; when that is not known, everything above the address
            size = ix.MemorySizeInfo(ins.memory_size).size or 1
            count = s.regs["rcx"].const if ins.has_rep_prefix or ins.has_repne_prefix else 1
            n = 1 << 20 if count is None else size * min(count, 1 << 20)
            a, v = trunc(s.regs["rdi"], self.bits), self.fresh(f"{mn}@{at:#x}", 8)
            if n:
                s.derefs.append((at, a, size, "w"))
                if s.down:  # after std it moves down from there
                    a = trunc(add(s.regs["rdi"], C(size - n, 64)), self.bits)
                self._forget(s, at, a, n)
                s.mem.append((a, n, v))  # one byte's name for all of it: load() gives each read its own
                s.stored.append((at, a, v))
        elif ins.op_count and ins.op_kind(0) == ix.OpKind.MEMORY:
            nb = ix.MemorySizeInfo(ins.memory_size).size or 8
            self.store(s, self.addr_of(s, ins), nb, self.fresh(f"{mn}@{at:#x}", nb * 8), at)
        if hidden_write(ins) and not (ins.is_string_instruction and ins.op_kind(0) in _ES_DI):
            self._outside(s, at, [])
            s.mem = [(a, n, self.fresh(f"{mn}@{at:#x}", v.w)) for a, n, v in s.mem]
        for u in _INFO.info(ins).used_registers():
            fam = _REGNAME.get(ix.RegisterExt.full_register(u.register))
            if u.access in _WRITES and fam in s.regs:
                s.regs[fam] = self.fresh(f"{mn}@{at:#x}")
        s.flags = None

    def _ijump(self, s: _State, ins, at: int, case):
        tbl = self.tables.get(at)
        if tbl is None:
            return "end", self._end(s, "unknown", at)
        table, targets = tbl
        idx = self._index(self.get(s, ins, 0, self.bits), table)
        out = []
        for k, t in enumerate(targets):
            if case and at in case and case[at] != k:
                continue
            c = cmp("eq", idx, C(k, idx.w)) if idx is not None else None
            out.append((t, c))
        if idx is None and not (case and at in case):
            s.unk.append(f"{at:#x}: jump-table index not found")
        return "branch", out

    @staticmethod
    def _index(target: X, table: int) -> X | None:
        """The table index in a computed jump target: the term scaled by the entry size in the address of the load
        from the table, with what is added to it (`dec rdi; mov rax, [T + rdi*8]` has x - 1, read as T - 8 + x*8).
        None when it is not clear what the index is."""
        def whole(t: X, k: int, off: int) -> X | None:
            return add(t, C(off // k, t.w)) if off % k == 0 else None

        stack, loose = [target], []
        while stack:
            x = stack.pop()
            if x.op == "ld":
                c, terms = _lin_parts(x.a[0])
                off = signed(c - table, x.a[0].w)
                if len(terms) == 1 and (off == 0 or not loose and abs(off) < 1 << 20):
                    ((t, k),) = terms.items()
                    if k in (4, 8) or off == 0 and k in (1, 2):
                        return whole(t, k, off)
                # the table base in a register set before the path started (a loop head): the one scaled term, the
                # rest unscaled. With a number added it is not known what belongs to the base
                scaled = [t for t, k in terms.items() if k in (4, 8)]
                if len(scaled) == 1 and len(terms) == 2 and all(k == 1 for t, k in terms.items() if t is not scaled[0]):
                    loose.append(scaled[0] if c == 0 else None)
            stack.extend(_kids(x))
        return loose[0] if len(loose) == 1 else None


# ---------------------------------------------------------------------------------- questions
def entry_reg(fam: str) -> X:
    return S(fam + "0")


def same(a: X, b: X, cond: list[X] | None = None, n: int = 96) -> tuple[bool | None, Env | None, int]:
    """Do a and b agree on every sampled input satisfying cond? (True, None, n) when they agreed
    on n samples, (False, witness, k) on the first disagreement, (None, None, 0) when no input
    satisfied cond or either side holds an unknown value."""
    if a.opaque or b.opaque:
        return None, None, 0
    if a.w != b.w:
        w = min(a.w, b.w)
        a, b = trunc(a, w), trunc(b, w)
    k = 0
    for e in envs(n, cond):
        k += 1
        if ev(a, e) != ev(b, e):
            return False, e, k
    smt = _smt()
    if smt is not None:  # memory safety off and z3 installed: a proof, or the counterexample sampling missed
        got, e = smt.same(a, b, cond, _this)
        if got == "refuted":
            return False, e, k + 1
        if got == "proved":
            return True, None, max(k, 1)
    return (True, None, k) if k else (None, None, 0)


def always(p: X, cond: list[X] | None = None, n: int = 96) -> bool | None:
    """True when p held on every sampled input satisfying cond, False when it failed on one."""
    if p.opaque:
        return None
    k = 0
    for e in envs(n, cond):
        k += 1
        if not ev(p, e):
            return False
    smt = _smt()
    if smt is not None:
        got, _ = smt.always(p, cond, _this)
        if got == "refuted":
            return False
        if got == "proved":
            return True
    return True if k else None


def _smt():
    """unsafe.z3x when the user turned memory safety off and z3 is installed, else None (the default:
    sampling only). The memory-safe paths never import z3 (tests/test_memory_safety.py)."""
    from . import unsafe
    m = unsafe.mode()
    if m not in _SMT:
        _SMT[m] = None
        if m != "on" and unsafe.load("z3") is not None:
            from .unsafe import z3x
            _SMT[m] = z3x
    return _SMT[m]


_SMT: dict = {}


def witness(e: Env, xs: list[X]) -> str:
    """The input values of a counterexample, for the record: `ecx0 = 1`."""
    names = sorted({n for x in xs for n in x.syms()})
    parts = []
    for nm in names[:6]:
        v = e.sym(nm, 64)
        sv = signed(v, 64)
        parts.append(f"{nm} = {sv if abs(sv) < 1 << 31 else hex(v)}")
    return ", ".join(parts)


import sys as _sys  # noqa: E402

_this = _sys.modules[__name__]
