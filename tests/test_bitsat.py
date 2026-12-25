"""The solver behind compare.py, against trying every input: "no input does that" is what a mark rests on."""

import itertools
import random
import time

import pytest

from maid import bitsat
from maid import symex as sx
from maid.symex import C, S, X

OPS1 = ("not", "neg", "shl", "lshr", "ashr", "mulc", "addc")
OPS2 = ("and", "or", "xor", "add", "sub", "mul", "vshl", "vlshr", "vashr", "udiv", "srem", "ite")
CMPS = ("eq", "ne", "ult", "ule", "slt", "sle")


def grow(rng, leaves, w, n):
    """A random expression of n operations over the leaves."""
    pool = list(leaves) + [C(rng.randrange(1 << w), w)]
    for _ in range(n):
        a, b = rng.choice(pool), rng.choice(pool)
        op = rng.choice(OPS1 + OPS2)
        if op == "not":
            x = X("not", (a,), w)
        elif op == "neg":
            x = sx.neg(a)
        elif op in ("shl", "lshr", "ashr"):
            x = sx.shift(op, a, C(rng.randrange(w), w))
        elif op == "mulc":
            x = sx.mul(a, C(rng.randrange(1 << w), w))
        elif op == "addc":
            x = sx.add(a, C(rng.randrange(1 << w), w))
        elif op in ("and", "or", "xor"):
            x = sx.bitop(op, a, b)
        elif op in ("add", "sub", "mul"):
            x = {"add": sx.add, "sub": sx.sub, "mul": sx.mul}[op](a, b)
        elif op in ("vshl", "vlshr", "vashr"):
            x = sx.shift(op[1:], a, b)
        elif op == "ite":
            x = sx.ite(sx.cmp(rng.choice(CMPS), a, b), a, rng.choice(pool))
        else:
            x = X(op, (a, b), w)
        pool.append(x)
    return pool[-1]


@pytest.mark.parametrize("seed", range(6))
def test_answers_match_trying_every_input(seed):
    rng = random.Random(seed)
    asker = bitsat.Asker(20)
    sat = unsat = unknown = 0
    for _ in range(60):
        w = 4
        syms = [S(f"v{i}", w) for i in range(2)]
        conds = [sx.cmp(rng.choice(CMPS), grow(rng, syms, w, rng.randrange(1, 7)), grow(rng, syms, w, rng.randrange(1, 4)))
                 for _ in range(rng.randrange(1, 4))]
        real = any(all(sx.ev(c, sx.Env(0, {"v0": p, "v1": q})) for c in conds)
                   for p, q in itertools.product(range(1 << w), repeat=2))
        try:
            got = asker.ask(conds)
        except bitsat.Unknown:
            unknown += 1  # a division stands for any word: allowed, never "no input"
            continue
        assert (got is not None) == real, conds
        sat += real
        unsat += not real
    assert sat > 10 and unsat > 5 and unknown < 20


@pytest.mark.parametrize("w", [8, 16, 32, 64])
def test_words_match_the_evaluator(w):
    """Each operation at its real width: the bits' value on random inputs is symex.ev's."""
    rng = random.Random(w)
    a, b = S("a", w), S("b", w)
    n8 = S("n", 8)
    exprs = [sx.add(a, b), sx.sub(a, sx.mul(b, C(10, w))), sx.mul(a, C(0xCCCCCCCD, w)), sx.shift("shl", a, C(3, w)),
             sx.shift("lshr", a, C(5, w)), sx.shift("ashr", a, C(5, w)), sx.shift("ashr", a, sx.ext("zext", n8, w)),
             sx.shift("shl", a, sx.ext("zext", n8, w)), sx.bitop("and", a, sx.neg(a)), X("not", (a,), w),
             sx.mul(sx.bitop("and", a, C(0x3F, w)), b), sx.ite(sx.cmp("slt", a, b), a, b),
             *(sx.ext("zext", sx.cmp(op, a, b), w) for op in CMPS)]
    if w > 8:
        exprs += [sx.ext("sext", sx.trunc(a, 8), w), sx.ext("zext", sx.trunc(a, 8), w)]
    asker = bitsat.Asker(30)
    special = [0, 1, sx.mask(w), 1 << (w - 1), (1 << (w - 1)) - 1]
    for x in exprs:
        for k in range(12):
            vals = {"a": rng.choice(special) if k < 6 else rng.getrandbits(w), "b": rng.choice(special) if k < 4 else rng.getrandbits(w),
                    "n": rng.randrange(256)}
            real = sx.ev(x, sx.Env(0, vals))
            given = [X("eq", (S(n, 8 if n == "n" else w), C(v, 8 if n == "n" else w)), 1) for n, v in vals.items()]
            assert asker.ask([*given, X("eq", (x, C(real, w)), 1)]) is not None, x
            assert asker.ask([*given, X("ne", (x, C(real, w)), 1)]) is None, x


def test_known_equalities_at_full_width_are_proved_and_near_misses_are_not():
    a, b = S("a", 64), S("b", 64)
    x32 = sx.trunc(a, 32)
    asker = bitsat.Asker(20)
    t = time.monotonic()
    same = [
        (sx.add(sx.bitop("xor", a, b), sx.mul(sx.bitop("and", a, b), C(2, 64))), sx.add(a, b)),
        (sx.bitop("and", x32, C(7, 32)), sx.sub(x32, sx.shift("shl", sx.shift("lshr", x32, C(3, 32)), C(3, 32)))),
        (sx.ite(sx.cmp("ult", a, b), a, b), sx.ite(sx.cmp("ule", b, a), b, a)),
    ]
    for p, q in same:
        assert asker.ask([X("ne", (p, q), 1)]) is None, (p, q)
    got = asker.ask([X("ne", (sx.ite(sx.cmp("ult", a, C(100, 64)), a, C(0, 64)), sx.ite(sx.cmp("ule", a, C(100, 64)), a, C(0, 64))), 1)])
    assert got == {"a": 100}
    assert time.monotonic() - t < 20


def test_an_answer_stays_near_the_input_it_starts_from():
    a, b = S("a", 64), S("b", 64)
    got = bitsat.Asker(5).ask([sx.cmp("ult", a, C(16, 64)), sx.cmp("ule", b, C(1 << 47, 64))],
                              near={"a": 77, "b": 0x10_0000_0000}.get)
    assert got["a"] < 16 and got["b"] <= 1 << 47


def test_division_is_never_called_impossible_without_reason():
    a = S("a", 32)
    asker = bitsat.Asker(5)
    q = X("udiv", (a, C(10, 32)), 32)
    with pytest.raises(bitsat.Unknown):
        asker.ask([sx.cmp("eq", q, C(0xFFFFFFF0, 32))])  # stands for any word: a "yes" that ev() rejects is not an answer
    assert asker.ask([X("ne", (sx.add(q, a), sx.add(a, q)), 1)]) is None  # the same division on both sides
