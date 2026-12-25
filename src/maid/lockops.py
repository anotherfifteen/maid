"""What each instruction does to the expressions lockstep.py follows, and, for the few instructions
emulate.Machine has no reading of, what it does to numbers (MORE). lockstep.Run checks one against the other.

r is the lockstep.Run, m its Machine.
"""

from __future__ import annotations

import math
import re
import struct

import iced_x86 as ix

from . import emulate
from . import symex as sx
from .emulate import M, Machine, Stop
from .symex import C, S, X

_FULL = {getattr(ix.Register, r.upper()): r for r in sx.GPR64}
_XMM = {getattr(ix.Register, f"ZMM{i}"): f"xmm{i}" for i in range(16)}
_IMM = sx._IMM


class Fault(Exception):
    """The code would crash here on this input."""


class Trap(Fault):
    """It stops itself here."""


class Half:
    """The bytes an expression is made of, and expressions made of bytes."""

    @staticmethod
    def byte(p: tuple[X, int]) -> X:
        x, k = p
        return x if x.w == 8 else sx.trunc(sx.shift("lshr", x, C(8 * k, x.w)), 8)

    @staticmethod
    def join(parts: list[tuple[X, int]]) -> X:
        n = len(parts)
        out, i = None, 0
        while i < n:
            x, k = parts[i]
            j = i + 1
            while j < n and parts[j][0] is x and parts[j][1] == k + j - i:
                j += 1
            size = j - i
            if size == n and x.w == 8 * n:
                return x
            piece = sx.shift("lshr", x, C(8 * k, x.w)) if k else x
            piece = sx.trunc(piece, 8 * size) if x.w > 8 * size else piece
            whole = sx.ext("zext", piece, 8 * n)
            whole = sx.mul(whole, C(1 << 8 * i, 8 * n)) if i else whole
            out = whole if out is None else sx.add(out, whole)
            i = j
        return out


# calls that give back memory of their own, or none: never a place in what they were given
SEPARATE = frozenset("""malloc calloc strdup strndup fopen fopen64 fdopen opendir popen tmpfile getenv secure_getenv setlocale nl_langinfo
strerror __ctype_b_loc __ctype_tolower_loc __ctype_toupper_loc""".split())
_MAKER = re.compile(r"(?:ret|out|got)\d+:([^+]*)")


def _elsewhere(x: X) -> bool:
    """Whether x is sure not to be an address in the function's own frame: what it was given is not, and neither
    is what a call gave back, unless the call may give back a place in what it was given (strchr)."""
    for n in x.syms():
        m = _MAKER.match(n)
        if n[0] == "?" or m and m[1] not in SEPARATE:
            return False
    return True


def on_stack(a: X) -> int | None:
    """How far a is from the stack pointer at entry; None for anything that is not a fixed distance from it."""
    return sx.apart(a, S("rsp0")) if "rsp0" in a.syms() else None


# Linux and macOS put the stack at the top of the lower half, but a thread's or a coroutine's may be anywhere. What is compared with
# any number but a small one hangs on where the stack is, and that is left open; so is whether it is one from up there.
_STACKS = range(0x7F00_0000_0000, 1 << 47)
_PLACES = range(1 << 16, (1 << 64) - (1 << 16))


def lt(a: X, b: X, signed: bool) -> X:
    """a < b, written one way whichever way round the code compares: a constant is always on the right."""
    op, w = "slt" if signed else "ult", a.w
    if w == 64 and (p := on_stack(a)) is not None and (q := on_stack(b)) is not None:
        return C(int(p < q), 1)
    if w == 64 and not signed and a.op != b.op and "c" in (a.op, b.op) and on_stack(a if b.op == "c" else b) is not None:
        k = (b if b.op == "c" else a).a[0]
        if k not in _PLACES:
            return C(int((k < _PLACES.start) == (a.op == "c")), 1)
    low, high = (1 << (w - 1), (1 << (w - 1)) - 1) if signed else (0, sx.mask(w))
    if a.op == "c" and b.op != "c":
        return C(0, 1) if a.a[0] == high else sx.lnot(lt(b, C(a.a[0] + 1, w), signed))
    if b.op == "c" and b.a[0] == low:
        return C(0, 1)
    if not signed and b.op == "c" and b.a[0] == 1:
        return eq(a, C(0, w))
    return sx.cmp(op, a, b)


def eq(a: X, b: X) -> X:
    """a == b, one expression for either order."""
    if a.w == 64 and ("rsp0" in a.syms()) != ("rsp0" in b.syms()) and "ite" not in (a.op, b.op):
        here, there = (a, b) if "rsp0" in a.syms() else (b, a)
        if on_stack(here) is not None and _elsewhere(there) and not (there.op == "c" and there.a[0] in _STACKS):
            return C(0, 1)  # nothing the function is given is an address in its own frame, and none is a constant
    if a.op == "c" or b.op == "ite":
        a, b = b, a
    if a.op == "ite" and "c" in (a.a[1].op, a.a[2].op) and (b.op == "c" or "rsp0" in b.syms()):
        # as when fgets gives back its buffer or NULL
        c, p, q = a.a[0], eq(a.a[1], b), eq(a.a[2], b)
        if p.op != "c":
            c, p, q = sx.lnot(c), q, p
        if p.op == "c":
            return sx.lor(c, q) if p.a[0] else sx.land(sx.lnot(c), q)
    if b.op == "c" and a.op in ("zext", "sext") and a.a[0].w < a.w:
        k = b.a[0]
        inner = a.a[0]
        if sx.ext(a.op, C(k, inner.w), a.w).a[0] != k:
            return C(0, 1)
        return eq(inner, C(k, inner.w))
    c = sx.cmp("eq", a, b)
    if c.op == "eq" and c.a[0].op == "lin":
        k, terms = c.a[0].a
        if sx.signed(terms[0][1], a.w) < 0:
            c = sx.cmp("eq", sx.neg(c.a[0]), C(0, a.w))
    return c


def sign(x: X) -> X:
    return lt(x, C(0, x.w), True)


# ---------------------------------------------------------------------------------- instructions
def _nothing(r, ins):
    return None


def _mov(r, ins):
    w = r.width(ins, 0)
    if ins.op_kind(0) == ix.OpKind.REGISTER and emulate._rinfo(ins.op_register(0))[0] not in _FULL:
        raise Stop(f"a move at {ins.ip:#x} is not modelled")
    r.put(ins, 0, r.get(ins, 1, w))


def _movx(r, ins):
    v = r.get(ins, 1, r.width(ins, 1))
    r.put(ins, 0, sx.ext("zext" if ins.mnemonic == M.MOVZX else "sext", v, r.width(ins, 0)))


def _lea(r, ins):
    a = r.address(ins)
    r.setr(ins.op_register(0), sx.trunc(a, r.width(ins, 0)))


def _xchg(r, ins):
    w = r.width(ins, 0)
    a, b = r.get(ins, 0, w), r.get(ins, 1, w)
    r.put(ins, 0, b)
    r.put(ins, 1, a)


def _alu(r, ins):
    mn, w = ins.mnemonic, r.width(ins, 0)
    a, b = r.get(ins, 0, w), r.get(ins, 1, w)
    cin = r.flag(r.flags, "c") if mn in (M.ADC, M.SBB) else None
    if mn in (M.ADD, M.ADC):
        x = sx.add(a, b) if cin is None else sx.add(sx.add(a, b), sx.ext("zext", cin, w))
        r.flags = "add", a, b, x, cin, None
    elif mn in (M.SUB, M.CMP, M.SBB):
        x = sx.sub(a, b) if cin is None else sx.sub(sx.sub(a, b), sx.ext("zext", cin, w))
        r.flags = "sub", a, b, x, cin, None
    else:
        if mn == M.AND and w == 64 and on_stack(a) is not None:
            x = _align(r, a, b, ins)
        else:
            x = sx.bitop({M.AND: "and", M.TEST: "and", M.OR: "or", M.XOR: "xor"}[mn], a, b)
        r.flags = "logic", a, b, x, None, None
    if mn not in (M.CMP, M.TEST):
        r.put(ins, 0, x)


def _align(r, a: X, b: X, ins) -> X:
    """Rounding the stack pointer down: every caller leaves it 8 past a multiple of 16."""
    to = -sx.signed(b.a[0], 64) if b.op == "c" else 0
    if to not in (2, 4, 8, 16):
        raise Stop(f"a stack address is rounded at {ins.ip:#x} in a way maid does not follow")
    off = on_stack(a)
    return sx.add(S("rsp0"), C(off - (off + 8) % to, 64))


def _incdec(r, ins):
    w = r.width(ins, 0)
    a, one, up = r.get(ins, 0, w), C(1, w), ins.mnemonic == M.INC
    x = sx.add(a, one) if up else sx.sub(a, one)
    r.flags = "inc" if up else "dec", a, one, x, None, r.flags
    r.put(ins, 0, x)


def _neg(r, ins):
    w = r.width(ins, 0)
    a = r.get(ins, 0, w)
    x = sx.neg(a)
    r.flags = "sub", C(0, w), a, x, None, None
    r.put(ins, 0, x)


def _not(r, ins):
    w = r.width(ins, 0)
    r.put(ins, 0, sx.bitop("xor", r.get(ins, 0, w), C(-1, w)))


def _put_shifted(r, ins, v: X, n: X) -> None:
    """Machine leaves memory alone when the count is 0; here the same value is written back."""
    r.put(ins, 0, v)
    if ins.op_kind(0) == ix.OpKind.MEMORY and r.w.ev(n) & (63 if r.width(ins, 0) == 64 else 31) == 0:
        r.m.due.pop()


def _shift(r, ins):
    mn, w = ins.mnemonic, r.width(ins, 0)
    kind = {M.SHL: "shl", M.SAL: "shl", M.SHR: "lshr", M.SAR: "ashr"}[mn]
    a = r.get(ins, 0, w)
    n = r.get(ins, 1, 8) if ins.op_count > 1 else C(1, 8)
    if n.op == "c":
        k = n.a[0] & (63 if w == 64 else 31)
        if k == 0:
            return _put_shifted(r, ins, a, n)
        if k >= w:  # an 8- or 16-bit value shifted out whole
            x = C(0, w) if kind != "ashr" else sx.shift("ashr", a, C(w - 1, w))
            r.flags = ("none",)
        else:
            x = sx.shift(kind, a, C(k, w))
            r.flags = kind, a, C(k, w), x, None, None
    else:
        x = sx.shift(kind, a, sx.ext("zext", n, w) if w > 8 else n)
        r.flags = ("none",)
    _put_shifted(r, ins, x, n)


def _rotate(r, ins):
    mn, w = ins.mnemonic, r.width(ins, 0)
    a = r.get(ins, 0, w)
    n = r.get(ins, 1, 8) if ins.op_count > 1 else C(1, 8)
    if n.op != "c" and w >= 32:  # shift's own count is taken modulo the width: a count of 0 leaves a on both sides
        k = sx.ext("zext", n, w)
        there, back = ("lshr", "shl") if mn == M.ROR else ("shl", "lshr")
        r.flags = ("none",)
        return _put_shifted(r, ins, sx.bitop("or", sx.shift(there, a, k), sx.shift(back, a, sx.neg(k))), n)
    k = r.w.pick(sx.bitop("and", n, C(63 if w == 64 else 31, 8)), ins.ip) % w
    if k:
        k = k if mn == M.ROR else w - k
        a = sx.bitop("or", sx.shift("lshr", a, C(k, w)), sx.shift("shl", a, C(w - k, w)))
        r.flags = ("none",)
    _put_shifted(r, ins, a, n)


def _bswap(r, ins):
    w = r.width(ins, 0)
    a = r.get(ins, 0, w)
    r.put(ins, 0, Half.join([(a, k) for k in reversed(range(w // 8))]))


def _wide(op: str, a: X, b: X) -> tuple[X, X]:
    """(low half, high half) of a product."""
    w = a.w
    if w == 64:
        return sx.mul(a, b), sx.mulh("umulh" if op == "zext" else "smulh", a, b)
    full = sx.mul(sx.ext(op, a, 2 * w), sx.ext(op, b, 2 * w))
    return sx.trunc(full, w), sx.trunc(sx.shift("lshr", full, C(w, 2 * w)) if w >= 16 else Half.byte((full, 1)), w)


def _overflow(lo: X, hi: X, signed: bool) -> X:
    return sx.lnot(eq(hi, sx.shift("ashr", lo, C(lo.w - 1, lo.w)) if signed else C(0, lo.w)))


def _imul(r, ins):
    if ins.op_count < 2:
        return _mul(r, ins)
    w, k = r.width(ins, 0), ins.op_count
    a, b = r.get(ins, k - 2, w), r.get(ins, k - 1, w)
    lo, hi = _wide("sext", a, b)
    r.flags = "mul", None, _overflow(lo, hi, True), None, None, None
    r.put(ins, 0, lo)


_AX = {8: ix.Register.AL, 16: ix.Register.AX, 32: ix.Register.EAX, 64: ix.Register.RAX}
_DX = {8: ix.Register.AH, 16: ix.Register.DX, 32: ix.Register.EDX, 64: ix.Register.RDX}


def _mul(r, ins):
    w, signed = r.width(ins, 0), ins.mnemonic == M.IMUL
    b = r.get(ins, 0, w)
    lo, hi = _wide("sext" if signed else "zext", r.getr(_AX[w]), b)
    r.setr(_AX[w], lo)
    r.setr(_DX[w], hi)
    r.flags = ("none",)  # Machine's overflow flag after the one-operand forms is only right for mul


def _div(r, ins):
    w, signed = r.width(ins, 0), ins.mnemonic == M.IDIV
    if w < 32:
        raise Stop(f"a {w}-bit division at {ins.ip:#x} is not modelled")
    d, a, top = r.get(ins, 0, w), r.getr(_AX[w]), r.getr(_DX[w])
    if r.w.decide(eq(d, C(0, w)), ins.ip):
        raise Fault(f"{ins.ip:#x} divides by zero")
    if signed:
        plain = top is sx.shift("ashr", a, C(w - 1, w))
        if plain and r.w.decide(sx.land(eq(d, C(-1, w)), eq(a, C(1 << (w - 1), w))), ins.ip):
            raise Fault(f"{ins.ip:#x} divides the smallest number by -1")
    else:
        plain = top.op == "c" and top.a[0] == 0
    if not plain:
        raise Stop(f"the division at {ins.ip:#x} is of a number wider than its register")
    k = "s" if signed else "u"
    if d.op == "c" and not signed and d.a[0] & (d.a[0] - 1) == 0:  # by a power of two
        n = d.a[0].bit_length() - 1
        q, rem = sx.shift("lshr", a, C(n, w)), sx.bitop("and", a, C(d.a[0] - 1, w))
    elif a.op == "c" and d.op == "c":
        q, rem = (C(sx.ev(X(k + o, (a, d), w), sx.Env(0)), w) for o in ("div", "rem"))
    else:
        q, rem = X(k + "div", (a, d), w), X(k + "rem", (a, d), w)
    r.setr(_AX[w], q)
    r.setr(_DX[w], rem)
    r.flags = ("none",)


def _widen(r, ins):
    src, dst = {M.CBW: (8, 16), M.CWDE: (16, 32), M.CDQE: (32, 64)}[ins.mnemonic]
    r.setr(_AX[dst], sx.ext("sext", r.getr(_AX[src]), dst))


def _cdq(r, ins):
    w = {M.CWD: 16, M.CDQ: 32, M.CQO: 64}[ins.mnemonic]
    r.setr(_DX[w], sx.shift("ashr", r.getr(_AX[w]), C(w - 1, w)))


def _push(r, ins):
    k = ins.op_kind(0)
    v = C(ins.immediate(0), 64) if k in _IMM else r.get(ins, 0, 64)
    if v.w != 64:
        raise Stop(f"a {v.w}-bit push at {ins.ip:#x} is not modelled")
    sp = sx.sub(r.regs["rsp"], C(8, 64))
    r.setr(ix.Register.RSP, sp)
    r.store(sp, v, ins.ip)


def _pop(r, ins):
    sp = r.regs["rsp"]
    v = r.load(sp, 8, ins.ip)
    r.setr(ix.Register.RSP, sx.add(sp, C(8, 64)))
    r.put(ins, 0, v)


def _leave(r, ins):
    sp = r.regs["rbp"]
    v = r.load(sp, 8, ins.ip)
    r.setr(ix.Register.RSP, sx.add(sp, C(8, 64)))
    r.setr(ix.Register.RBP, v)


def _call(r, ins):
    return r.call(ins)


def _jmp(r, ins):
    return r.jump(ins)


def _ret(r, ins):
    return r.ret(ins)


def _carry(r, ins):
    before = r.flags
    b = {M.CLC: lambda: C(0, 1), M.STC: lambda: C(1, 1), M.CMC: lambda: sx.lnot(r.flag(before, "c"))}[ins.mnemonic]()
    r.flags = "carry", None, b, None, None, before


def _string(r, ins):
    """movs and stos, forward."""
    mn = emulate.ix_mnemonic(ins)
    size = {"b": 1, "w": 2, "d": 4, "q": 8}.get(mn[-1], 0)
    if not size or not mn.startswith(("movs", "stos")) or r.m.flags["df"]:
        raise Stop(f"{mn} at {ins.ip:#x} is not modelled")
    rep = ins.has_rep_prefix or ins.has_repe_prefix or ins.has_repne_prefix
    n = r.w.pick(r.regs["rcx"], ins.ip) if rep else 1
    if n * size > 1 << 16:
        raise Stop(f"{mn} at {ins.ip:#x} moves more bytes than maid follows")
    di, si = r.regs["rdi"], r.regs["rsi"]
    if n:
        if mn.startswith("stos"):
            v = r.getr(_AX[8 * size])
            parts = [(v, k) for k in range(size)] * n
        else:
            parts = r._parts(si, n * size, ins.ip)
            d, s = r.locate(di, 1, ins.ip), r.locate(si, 1, ins.ip)
            if n > 1 and d[0] == s[0] and s[1] < d[1] < s[1] + n * size:
                raise Stop(f"{mn} at {ins.ip:#x} copies over its own source")
            r.setr(ix.Register.RSI, sx.add(si, C(n * size, 64)))
        r._store(di, parts, ins.ip, f"{size} bytes at a time" if n > 1 and mn.startswith("movs") else "")
        r.setr(ix.Register.RDI, sx.add(di, C(n * size, 64)))
    if rep:
        r.setr(ix.Register.RCX, C(0, 64))


# ---------------------------------------------------------------------------------- vectors
def _xname(ins, i: int) -> str | None:
    return _XMM.get(emulate._rinfo(ins.op_register(i))[0]) if ins.op_kind(i) == ix.OpKind.REGISTER else None


def _xget(r, ins, i: int, n: int) -> list[tuple[X, int]]:
    name = _xname(ins, i)
    if name:
        return r.xmm[name][:n]
    if ins.op_kind(i) == ix.OpKind.MEMORY:
        return r._parts(r.address(ins), n, ins.ip)
    v = r.get(ins, i, 8 * n)
    return [(v, k) for k in range(n)]


def _xset(r, name: str, parts: list[tuple[X, int]]) -> None:
    r.xmm[name] = parts
    r.wrote.append((next(k for k, v in _XMM.items() if v == name), name))


_ZERO = [(C(0, 8), 0)]


def _vmove(r, ins):
    mn = ins.mnemonic
    n = {M.MOVD: 4, M.MOVQ: 8}.get(mn, 16)
    if n == 16 and max(r.width(ins, 0), r.width(ins, 1)) != 128:
        raise Stop(f"{emulate.ix_mnemonic(ins)} at {ins.ip:#x} is not modelled")
    parts, to = _xget(r, ins, 1, n), _xname(ins, 0)
    if to:
        _xset(r, to, parts + _ZERO * (16 - n))
    elif ins.op_kind(0) == ix.OpKind.MEMORY:
        r._store(r.address(ins), parts, ins.ip)
    else:
        r.setr(ins.op_register(0), Half.join(parts))


def _vlogic(r, ins):
    mn, to = ins.mnemonic, _xname(ins, 0)
    if to is None or r.width(ins, 0) != 128:
        raise Stop(f"{emulate.ix_mnemonic(ins)} at {ins.ip:#x} is not modelled")
    op = "xor" if mn in (M.PXOR, M.XORPS) else "and" if mn in (M.PAND, M.ANDPS) else "or"
    if op == "xor" and _xname(ins, 1) == to:
        _xset(r, to, _ZERO * 16)
        return
    a, b, out = r.xmm[to], _xget(r, ins, 1, 16), []
    for h in (0, 8):
        v = sx.bitop(op, Half.join(a[h:h + 8]), Half.join(b[h:h + 8]))
        out += [(v, k) for k in range(8)]
    _xset(r, to, out)


# ---------------------------------------------------------------------------------- floating point
# Machine computes it on this input's numbers. The expressions hold a symbol for each result, the same one
# wherever the same operation is done on the same expressions (World.term): enough to show two results equal
# when they are computed alike, and never enough to say more.
def _double(r, ins):
    mn = ins.mnemonic
    if mn == M.MOVSD:
        return _low_move(r, ins, 8)
    if mn in (M.UCOMISD, M.COMISD):
        return _fcompare(r, ins, 8)
    size = r.width(ins, 1) // 8 if ins.op_kind(1) == ix.OpKind.MEMORY or mn == M.CVTSI2SD else 8
    b = Half.join(_xget(r, ins, 1, size))
    trial = type(r.m).__new__(type(r.m))
    trial.__dict__.update(r.m.__dict__)
    trial.regs, trial.flags = dict(r.m.regs), dict(r.m.flags)
    trial.scalar_double(ins, mn)
    _fresult(r, ins, [] if mn in (M.CVTSI2SD, M.CVTTSD2SI, M.CVTSD2SI, M.SQRTSD) else [8], b, trial.regs, 8)


def _fresult(r, ins, with_first, b: X, regs: dict, size: int) -> None:
    """Name what an operation left in its destination. with_first: it also reads the destination's low bytes."""
    full = emulate._rinfo(ins.op_register(0))[0]
    args = [Half.join(r.xmm[_XMM[full]][:n]) for n in with_first] + [b]
    op = emulate.ix_mnemonic(ins)
    if full not in _XMM:
        w = r.width(ins, 0)
        r.setr(ins.op_register(0), r.w.term(f"{op}{w}", args, regs[full] & sx.mask(w), w))
        return
    v = regs[full] & sx.mask(8 * size)
    u = r.w.term(op, args, v, 8 * size, nan=_isnan(v, size))
    _xset(r, _XMM[full], [(u, k) for k in range(size)] + r.xmm[_XMM[full]][size:])


def _isnan(v: int, size: int) -> bool:
    return v & sx.mask(8 * size - 1) > (0x7FF << 52 if size == 8 else 0xFF << 23)


def _low_move(r, ins, n: int) -> None:
    parts, to = _xget(r, ins, 1, n), _xname(ins, 0)
    if to:
        _xset(r, to, parts + (_ZERO * (16 - n) if ins.op_kind(1) == ix.OpKind.MEMORY else r.xmm[to][n:]))
    else:
        r._store(r.address(ins), parts, ins.ip)


def _fcompare(r, ins, n: int) -> None:
    """One of four outcomes: above 0, below 1, equal 2, no order 3. The carry flag is its low bit, zero its high one."""
    a, b = (Half.join(_xget(r, ins, i, n)) for i in (0, 1))
    p, q = r.w.ev(a), r.w.ev(b)
    x, y = (Machine._d(v) if n == 8 else _f32(v) for v in (p, q))
    v = 3 if x != x or y != y else 2 if x == y else 1 if x < y else 0
    t, swapped = r.w.compare_term(f"fcmp{n}", a, b, v, {0: 1, 1: 0}.get(v, v))
    c, z = sx.trunc(t, 1), sx.trunc(sx.shift("lshr", t, C(1, 8)), 1)
    if swapped:
        c = sx.lor(sx.land(sx.lnot(c), sx.lnot(z)), sx.land(c, z))
    r.flags = "float", c, z, None, None, None


def _f32(v: int) -> float:
    return struct.unpack("<f", (v & sx.mask(32)).to_bytes(4, "little"))[0]


def _q32(x: float) -> int:
    """The nearest single: exact for one operation done in doubles, which have more than twice its digits."""
    try:
        return int.from_bytes(struct.pack("<f", x), "little")
    except OverflowError:
        return 0x7F80_0000 | (x < 0) << 31


def _single_numbers(m, ins) -> None:
    mn, full = ins.mnemonic, emulate._rinfo(ins.op_register(0))[0]

    def low(i: int, n: int) -> int:
        if ins.op_kind(i) == ix.OpKind.MEMORY:
            return int.from_bytes(m.read(m.addr_of(ins), n), "little")
        return m.get_reg(ins.op_register(i)) & sx.mask(8 * n)

    if mn in (M.UCOMISS, M.COMISS):
        a, b = _f32(low(0, 4)), _f32(low(1, 4))
        un = a != a or b != b
        m.flags.update(zf=int(un or a == b), pf=int(un), cf=int(un or a < b), of=0, sf=0)
        return
    size = 4
    if mn == M.CVTSI2SS:
        w = m.width(ins, 1)
        v = sx.signed(low(1, w // 8), w)
        k = max(0, abs(v).bit_length() - 50)  # more digits than a double has: keep whether any were lost
        out = _q32(math.ldexp(float((abs(v) >> k) | (abs(v) & sx.mask(k) != 0)), k) * (-1 if v < 0 else 1))
    elif mn in (M.CVTTSS2SI, M.CVTSS2SI):
        x = _f32(low(1, 4))
        if mn == M.CVTSS2SI and not (math.isnan(x) or math.isinf(x)):
            x = float(round(x))
        w = m.width(ins, 0)
        m.put(ins, 0, Machine._trunc(x, w), w)
        return
    elif mn == M.CVTSS2SD:
        out, size = Machine._q(_f32(low(1, 4))), 8
    elif mn == M.CVTSD2SS:
        out = _q32(Machine._d(low(1, 8)))
    else:
        double = mn in (M.MINSD, M.MAXSD)
        size = 8 if double else 4
        p, q = low(0, size), low(1, size)
        a, b = (Machine._d(v) if double else _f32(v) for v in (p, q))
        if mn in (M.MINSD, M.MINSS):
            out = p if a < b else q
        elif mn in (M.MAXSD, M.MAXSS):
            out = p if a > b else q
        elif mn == M.DIVSS and b == 0:
            out = _q32(math.nan if a == 0 or a != a else math.copysign(math.inf, a) * math.copysign(1.0, b))
        elif mn == M.SQRTSS:
            out = _q32(math.sqrt(b) if b >= 0 else math.nan)
        else:
            out = _q32({M.ADDSS: a + b, M.SUBSS: a - b, M.MULSS: a * b}[mn] if mn != M.DIVSS else a / b)
    old = m.regs.get(full, 0) & sx.mask(128)
    m.regs[full] = old >> 8 * size << 8 * size | out


def _single(r, ins):
    mn = ins.mnemonic
    if mn == M.MOVSS:
        return _low_move(r, ins, 4)
    if mn in (M.UCOMISS, M.COMISS):
        return _fcompare(r, ins, 4)
    double = mn in (M.MINSD, M.MAXSD)
    size = r.width(ins, 1) // 8 if mn == M.CVTSI2SS else 8 if double or mn == M.CVTSD2SS else 4
    b = Half.join(_xget(r, ins, 1, size))
    trial = type(r.m).__new__(type(r.m))
    trial.__dict__.update(r.m.__dict__)
    trial.regs, trial.flags = dict(r.m.regs), dict(r.m.flags)
    _single_numbers(trial, ins)
    alone = mn in (M.CVTSI2SS, M.CVTTSS2SI, M.CVTSS2SI, M.CVTSS2SD, M.CVTSD2SS, M.SQRTSS)
    n = 8 if double or mn == M.CVTSS2SD else 4
    _fresult(r, ins, [] if alone else [n], b, trial.regs, n)


def _low_move_numbers(m, ins, n: int = 4) -> None:
    if ins.op_kind(0) == ix.OpKind.MEMORY:
        m.write(m.addr_of(ins), (m.get_reg(ins.op_register(1)) & sx.mask(8 * n)).to_bytes(n, "little"))
        return
    full = emulate._rinfo(ins.op_register(0))[0]
    if ins.op_kind(1) == ix.OpKind.MEMORY:
        m.regs[full] = int.from_bytes(m.read(m.addr_of(ins), n), "little")
    else:
        old = m.regs.get(full, 0) & sx.mask(128)
        m.regs[full] = old >> 8 * n << 8 * n | m.get_reg(ins.op_register(1)) & sx.mask(8 * n)


# ---------------------------------------------------------------------------------- bits
def _bt_numbers(m, ins) -> None:
    w = m.width(ins, 0)
    a, k = m.get(ins, 0, w), m.get(ins, 1, w if ins.op_kind(1) == ix.OpKind.REGISTER else 8) % w
    m.flags["cf"] = a >> k & 1
    if ins.mnemonic != M.BT:
        m.put(ins, 0, {M.BTS: a | 1 << k, M.BTR: a & ~(1 << k), M.BTC: a ^ 1 << k}[ins.mnemonic], w)


def _bt(r, ins):
    w, mn = r.width(ins, 0), ins.mnemonic
    if ins.op_kind(0) == ix.OpKind.MEMORY and ins.op_kind(1) == ix.OpKind.REGISTER:
        raise Stop(f"{emulate.ix_mnemonic(ins)} at {ins.ip:#x} may reach past its operand: not modelled")
    a = r.get(ins, 0, w)
    k = r.get(ins, 1, w) if ins.op_kind(1) == ix.OpKind.REGISTER else C(ins.immediate(1), w)
    k = sx.bitop("and", k, C(w - 1, w))
    r.flags = "carry", None, sx.trunc(sx.shift("lshr", a, k), 1), None, None, r.flags
    if mn != M.BT:
        bit = sx.shift("shl", C(1, w), k)
        r.put(ins, 0, sx.bitop("or", a, bit) if mn == M.BTS else sx.bitop("xor", a, bit) if mn == M.BTC else
              sx.bitop("and", a, sx.bitop("xor", bit, C(-1, w))))


def _scan_numbers(m, ins) -> None:
    mn, w = ins.mnemonic, m.width(ins, 0)
    a = m.get(ins, 1, w)
    if mn in (M.BSF, M.BSR):
        m.flags["zf"] = int(a == 0)
        if a:
            m.put(ins, 0, (a & -a).bit_length() - 1 if mn == M.BSF else a.bit_length() - 1, w)
        return
    v = a.bit_count() if mn == M.POPCNT else w - a.bit_length() if mn == M.LZCNT else (a & -a).bit_length() - 1 if a else w
    m.flags.update(cf=int(mn != M.POPCNT and a == 0), zf=int(v == 0 if mn != M.POPCNT else a == 0))
    if mn == M.POPCNT:
        m.flags.update(of=0, sf=0, pf=0)
    m.put(ins, 0, v, w)


def _scan(r, ins):
    mn, w = ins.mnemonic, r.width(ins, 0)
    if w < 32:
        raise Stop(f"a {w}-bit {emulate.ix_mnemonic(ins)} at {ins.ip:#x} is not modelled")
    a = r.get(ins, 1, w)
    zero = eq(a, C(0, w))
    if mn == M.POPCNT:
        x = a
        for k in range(w.bit_length() - 1):  # pairs, fours, ...: each half added to its neighbour
            half = 1 << k
            low = C(sum(sx.mask(half) << i for i in range(0, w, 2 * half)), w)
            x = sx.add(sx.bitop("and", x, low), sx.bitop("and", sx.shift("lshr", x, C(half, w)), low))
        r.flags = "logic", None, None, x, None, None
        r.put(ins, 0, x)
        return
    if mn in (M.BSF, M.BSR) and r.w.decide(zero, ins.ip):
        old = r.getr(ins.op_register(0))
        r.setr(ins.op_register(0), r.w.unknown(f"what {emulate.ix_mnemonic(ins)} leaves for zero", r.w.ev(old), w, True))
        if w == 32:  # the numbers' register kept its upper half: it is unknown too
            r.m.regs[emulate._rinfo(ins.op_register(0))[0]] &= sx.mask(32)
        r.flags = "given", C(0, 1), C(1, 1), None, None, None
        return
    down = mn in (M.BSR, M.LZCNT)
    n, x, half = C(0, w), a, w // 2
    while half:  # halve the word: is the bit in the half looked at first?
        part = sx.shift("lshr", x, C(w - half, w)) if down else sx.bitop("and", x, C(sx.mask(half), w))
        none = eq(part, C(0, w))
        n = sx.add(n, sx.ite(none, C(half, w), C(0, w)))
        x = sx.ite(none, sx.shift("shl" if down else "lshr", x, C(half, w)), x)
        half //= 2
    if mn == M.BSR:
        n = sx.sub(C(w - 1, w), n)
    if mn in (M.TZCNT, M.LZCNT):
        n = sx.ite(zero, C(w, w), n)
        r.flags = "given", zero, eq(n, C(0, w)), None, None, None
    else:
        r.flags = "given", C(0, 1), zero, None, None, None
    r.put(ins, 0, n)


def _double_shift_numbers(m, ins) -> None:
    w = m.width(ins, 0)
    a, b, k = m.get(ins, 0, w), m.get(ins, 1, w), m.get(ins, 2, 8) & (63 if w == 64 else 31)
    if k:
        left = ins.mnemonic == M.SHLD
        v = (a << k | b >> w - k if left else a >> k | b << w - k) & sx.mask(w)
        m.flags.update(cf=a >> (w - k if left else k - 1) & 1, zf=int(v == 0), sf=v >> w - 1)
        a = v
    m.put(ins, 0, a, w)


def _double_shift(r, ins):
    w, left = r.width(ins, 0), ins.mnemonic == M.SHLD
    if w < 32:
        raise Stop(f"a {w}-bit {emulate.ix_mnemonic(ins)} at {ins.ip:#x} is not modelled")
    a, b = r.get(ins, 0, w), r.get(ins, 1, w)
    k = r.w.pick(sx.bitop("and", r.get(ins, 2, 8), C(w - 1, 8)), ins.ip)
    if k:
        one, two = (sx.shift("shl", a, C(k, w)), sx.shift("lshr", b, C(w - k, w))) if left else \
            (sx.shift("lshr", a, C(k, w)), sx.shift("shl", b, C(w - k, w)))
        out = sx.bitop("or", one, two)
        carry = sx.trunc(sx.shift("lshr", a, C(w - k if left else k - 1, w)), 1)
        r.flags = "given", carry, eq(out, C(0, w)), out, None, None
        a = out
    r.put(ins, 0, a)


# ---------------------------------------------------------------------------------- packed integers
def _full(ins) -> None:
    if any(ins.op_kind(i) == ix.OpKind.REGISTER and emulate._rinfo(ins.op_register(i))[1] not in (4, 8, 16) for i in range(ins.op_count)) \
            or any(ins.op_kind(i) == ix.OpKind.REGISTER and ix.Register.MM0 <= ins.op_register(i) <= ix.Register.MM7
                   for i in range(ins.op_count)):
        raise Stop(f"{emulate.ix_mnemonic(ins)} at {ins.ip:#x} is not modelled at this size")


def _bytes_of(m, ins, i: int, n: int = 16) -> list[int]:
    if ins.op_kind(i) == ix.OpKind.MEMORY:
        return list(m.read(m.addr_of(ins), n))
    return list((m.regs.get(emulate._rinfo(ins.op_register(i))[0], 0) & sx.mask(128)).to_bytes(16, "little"))[:n]


def _moved(ins) -> tuple[list, int]:
    """(where each byte of the destination comes from, bytes read of the second operand). ("a", k) is byte k
    of the destination before, ("b", k) byte k of the source, None a zero."""
    mn = ins.mnemonic
    name = emulate.ix_mnemonic(ins)
    keep = [("a", k) for k in range(16)]
    if name.startswith(("punpck", "unpck")):
        size = {"bw": 1, "wd": 2, "ldq": 4, "hdq": 4, "ps": 4, "pd": 8}.get(name[-2:] if name[-2:] != "dq" else name[-3:], 8)
        start = 8 if name[5:7] in ("kh", "hp") or name.startswith("unpckh") else 0
        out = []
        for i in range(8 // size):
            for src in "ab":
                out += [(src, start + i * size + k) for k in range(size)]
        return out, 16
    if mn in (M.PSLLDQ, M.PSRLDQ):
        n = min(ins.immediate(1) & 0xFF, 16)
        return ([None] * n + keep)[:16] if mn == M.PSLLDQ else (keep + [None] * n)[n:n + 16], 0
    imm = ins.immediate(ins.op_count - 1) & 0xFF if ins.op_kind(ins.op_count - 1) in _IMM else 0
    if mn == M.PSHUFD:
        return [("b", 4 * (imm >> 2 * i & 3) + k) for i in range(4) for k in range(4)], 16
    if mn in (M.PSHUFLW, M.PSHUFHW):
        base = 0 if mn == M.PSHUFLW else 8
        half = [("b", base + 2 * (imm >> 2 * i & 3) + k) for i in range(4) for k in range(2)]
        rest = [("b", 8 - base + k) for k in range(8)]
        return (half + rest if base == 0 else rest + half), 16
    if mn == M.SHUFPS:
        return [("a" if i < 2 else "b", 4 * (imm >> 2 * i & 3) + k) for i in range(4) for k in range(4)], 16
    if mn == M.SHUFPD:
        return [(s, 8 * (imm >> i & 1) + k) for i, s in enumerate("ab") for k in range(8)], 16
    b = [("b", k) for k in range(16)]
    if mn == M.MOVHLPS:
        return b[8:] + keep[8:], 16
    if mn == M.MOVLHPS or mn in (M.MOVHPS, M.MOVHPD):
        return keep[:8] + b[:8], 8
    if mn in (M.MOVLPS, M.MOVLPD):
        return b[:8] + keep[8:], 8
    return b, 16  # MOVAPD and its like


def _shuffle_numbers(m, ins) -> None:
    if ins.op_kind(0) == ix.OpKind.MEMORY:
        high = ins.mnemonic in (M.MOVHPS, M.MOVHPD)
        n = 8 if high or ins.mnemonic in (M.MOVLPS, M.MOVLPD) else 16
        m.write(m.addr_of(ins), bytes(_bytes_of(m, ins, 1)[8 * high:8 * high + n]))
        return
    where, n = _moved(ins)
    a, b = _bytes_of(m, ins, 0), _bytes_of(m, ins, 1, n) if n else []
    m.regs[emulate._rinfo(ins.op_register(0))[0]] = int.from_bytes(
        bytes(0 if p is None else (a if p[0] == "a" else b)[p[1]] for p in where), "little")


def _shuffle(r, ins):
    _full(ins)
    if ins.op_kind(0) == ix.OpKind.MEMORY:
        high = ins.mnemonic in (M.MOVHPS, M.MOVHPD)
        n = 8 if high or ins.mnemonic in (M.MOVLPS, M.MOVLPD) else 16
        r._store(r.address(ins), _xget(r, ins, 1, 16)[8 * high:8 * high + n], ins.ip)
        return
    where, n = _moved(ins)
    to = _xname(ins, 0)
    a, b = r.xmm[to], _xget(r, ins, 1, n) if n else []
    _xset(r, to, [_ZERO[0] if p is None else (a if p[0] == "a" else b)[p[1]] for p in where])


def _lane_op(ins) -> tuple[str, int]:
    """(operation, lane width in bits) of a packed instruction, from its name."""
    name = emulate.ix_mnemonic(ins)
    if name in ("pandn", "andnps", "andnpd"):
        return "andn", 64
    if name in ("andpd", "orpd", "xorpd"):
        return {"a": "and", "o": "or", "x": "xor"}[name[0]], 64
    if name in ("pminub", "pmaxub", "pminsw", "pmaxsw"):
        return name[1:5], 8 if name[-1] == "b" else 16
    return name[1:-1], {"b": 8, "w": 16, "d": 32, "q": 64}[name[-1]]


def _packed_numbers(m, ins) -> None:
    op, w = _lane_op(ins)
    a = int.from_bytes(bytes(_bytes_of(m, ins, 0)), "little")
    if ins.op_kind(1) in _IMM:
        k = ins.immediate(1) & 0xFF
        b = sum(k << i for i in range(0, 128, w)) if k < w else None
    else:
        b = int.from_bytes(bytes(_bytes_of(m, ins, 1)), "little")
    out, top = 0, sx.mask(w)
    for i in range(0, 128, w):
        x = a >> i & top
        if b is None:
            v = sx.signed(x, w) >> w - 1 if op == "sra" else 0
        else:
            y = b >> i & top
            sx_, sy = sx.signed(x, w), sx.signed(y, w)
            v = {"add": lambda: x + y, "sub": lambda: x - y, "mull": lambda: x * y, "cmpeq": lambda: -(x == y),
                 "cmpgt": lambda: -(sx_ > sy), "sll": lambda: x << y, "srl": lambda: x >> y, "sra": lambda: sx_ >> y,
                 "minu": lambda: min(x, y), "maxu": lambda: max(x, y), "mins": lambda: min(sx_, sy), "maxs": lambda: max(sx_, sy),
                 "and": lambda: x & y, "or": lambda: x | y, "xor": lambda: x ^ y, "andn": lambda: ~x & y,
                 "mulud": lambda: (x & 0xFFFF_FFFF) * (y & 0xFFFF_FFFF)}[op]()
        out |= (v & top) << i
    m.regs[emulate._rinfo(ins.op_register(0))[0]] = out


def _packed(r, ins):
    _full(ins)
    op, w = _lane_op(ins)
    to, n, ones = _xname(ins, 0), w // 8, C(-1, w)
    if op in ("sll", "srl", "sra") and ins.op_kind(1) not in _IMM:
        raise Stop(f"{emulate.ix_mnemonic(ins)} at {ins.ip:#x} is not modelled")
    if op == "xor" and _xname(ins, 1) == to:
        _xset(r, to, _ZERO * 16)
        return
    if op == "cmpeq" and _xname(ins, 1) == to:
        _xset(r, to, [(C(0xFF, 8), 0)] * 16)
        return
    a, out = r.xmm[to], []
    k = ins.immediate(1) & 0xFF if ins.op_kind(1) in _IMM else None
    b = _xget(r, ins, 1, 16) if k is None else None
    for i in range(0, 16, n):
        x = Half.join(a[i:i + n])
        if b is None:
            if k >= w:
                v = sx.shift("ashr", x, C(w - 1, w)) if op == "sra" else C(0, w)
            else:
                v = sx.shift({"sll": "shl", "srl": "lshr", "sra": "ashr"}[op], x, C(k, w))
        else:
            y = Half.join(b[i:i + n])
            if op in ("add", "sub", "mull"):
                v = {"add": sx.add, "sub": sx.sub, "mull": sx.mul}[op](x, y)
            elif op in ("and", "or", "xor"):
                v = sx.bitop(op, x, y)
            elif op == "andn":
                v = sx.bitop("and", sx.bitop("xor", x, ones), y)
            elif op == "mulud":
                v = sx.mul(sx.ext("zext", sx.trunc(x, 32), 64), sx.ext("zext", sx.trunc(y, 32), 64))
            elif op in ("cmpeq", "cmpgt"):
                v = sx.ite(eq(x, y) if op == "cmpeq" else lt(y, x, True), ones, C(0, w))
            else:
                less = lt(x, y, op[-1] == "s")
                v = sx.ite(less, x, y) if op.startswith("min") else sx.ite(less, y, x)
        out += [(v, j) for j in range(n)]
    _xset(r, to, out)


def _mask_numbers(m, ins) -> None:
    b = _bytes_of(m, ins, 1)
    n = {M.PMOVMSKB: 1, M.MOVMSKPS: 4, M.MOVMSKPD: 8}[ins.mnemonic]
    m.set_reg(ins.op_register(0), sum((b[i + n - 1] >> 7) << i // n for i in range(0, 16, n)))


def _sign_mask(r, ins):
    _full(ins)
    b = _xget(r, ins, 1, 16)
    n = {M.PMOVMSKB: 1, M.MOVMSKPS: 4, M.MOVMSKPD: 8}[ins.mnemonic]
    out = C(0, 32)
    for i in range(0, 16, n):
        bit = sx.ext("zext", sign(Half.byte(b[i + n - 1])), 32)
        out = sx.add(out, sx.mul(bit, C(1 << i // n, 32)))
    r.setr(ins.op_register(0), out)


def _trap(r, ins):
    raise Trap(f"{ins.ip:#x} is {emulate.ix_mnemonic(ins)}, where the program stops itself")


DO = {}
for _names, _f in (
        ("NOP ENDBR64 ENDBR32 PAUSE LFENCE MFENCE SFENCE PREFETCHNTA PREFETCHT0 PREFETCHT1 PREFETCHT2 CLD", _nothing),
        ("MOV", _mov), ("MOVZX MOVSX MOVSXD", _movx), ("LEA", _lea), ("XCHG", _xchg),
        ("ADD ADC SUB SBB CMP AND OR XOR TEST", _alu), ("INC DEC", _incdec), ("NEG", _neg), ("NOT", _not),
        ("SHL SAL SHR SAR", _shift), ("ROL ROR", _rotate), ("BSWAP", _bswap), ("IMUL", _imul), ("MUL", _mul),
        ("DIV IDIV", _div), ("CBW CWDE CDQE", _widen), ("CWD CDQ CQO", _cdq), ("PUSH", _push), ("POP", _pop),
        ("LEAVE", _leave), ("CALL", _call), ("JMP", _jmp), ("RET", _ret), ("CLC STC CMC", _carry),
        ("MOVSB MOVSW MOVSQ STOSB STOSW STOSD STOSQ", _string),
        ("UD2 UD1 UD0 HLT INT3", _trap),
        ("MOVD MOVQ MOVDQA MOVDQU MOVAPS MOVUPS", _vmove), ("PXOR XORPS PAND POR ANDPS ORPS", _vlogic),
        ("ADDSD SUBSD MULSD DIVSD CVTSI2SD CVTTSD2SI CVTSD2SI UCOMISD COMISD SQRTSD", _double)):
    for _n in _names.split():
        DO[getattr(M, _n)] = _f


MORE = {}
for _names, _f, _g in (
        ("BT BTS BTR BTC", _bt, _bt_numbers), ("BSF BSR TZCNT LZCNT POPCNT", _scan, _scan_numbers),
        ("SHLD SHRD", _double_shift, _double_shift_numbers),
        ("PUNPCKLBW PUNPCKLWD PUNPCKLDQ PUNPCKLQDQ PUNPCKHBW PUNPCKHWD PUNPCKHDQ PUNPCKHQDQ UNPCKLPS UNPCKHPS UNPCKLPD UNPCKHPD "
         "PSLLDQ PSRLDQ PSHUFD PSHUFLW PSHUFHW SHUFPS SHUFPD MOVHLPS MOVLHPS MOVHPS MOVHPD MOVLPS MOVLPD MOVAPD MOVUPD",
         _shuffle, _shuffle_numbers),
        ("PADDB PADDW PADDD PADDQ PSUBB PSUBW PSUBD PSUBQ PMULLW PMULUDQ PCMPEQB PCMPEQW PCMPEQD PCMPGTB PCMPGTW PCMPGTD "
         "PSLLW PSLLD PSLLQ PSRLW PSRLD PSRLQ PSRAW PSRAD PMINUB PMAXUB PMINSW PMAXSW PANDN ANDNPS ANDNPD ANDPD ORPD XORPD",
         _packed, _packed_numbers),
        ("PMOVMSKB MOVMSKPS MOVMSKPD", _sign_mask, _mask_numbers),
        ("ADDSS SUBSS MULSS DIVSS SQRTSS MINSS MAXSS MINSD MAXSD CVTSI2SS CVTTSS2SI CVTSS2SI CVTSS2SD CVTSD2SS UCOMISS COMISS",
         _single, _single_numbers),
        ("MOVSS", _single, _low_move_numbers)):
    for _n in _names.split():
        DO[getattr(M, _n)], MORE[getattr(M, _n)] = _f, _g


def _movsd(r, ins):  # two instructions share the name: a string move, and a move of a double
    return _string(r, ins) if ins.is_string_instruction else _double(r, ins)


DO[M.MOVSD] = _movsd
