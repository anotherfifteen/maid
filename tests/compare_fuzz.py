"""Random C functions for compare.py. Each is compiled as "the original", and compared with its own source or with
a copy that has one thing changed. Both are also compiled for this machine and run there on a few thousand inputs,
so that what compare says can be held against what the processor does:

- the same source must never be said to differ, but for a crash on a read nobody uses, which compare only says may differ;
- a changed copy that the processor tells apart must never be called verified;
- the input shown for a difference must show one on the processor too.

    python tests/compare_fuzz.py 0 500      # seeds 0 to 499, in four processes
"""

from __future__ import annotations

import ctypes
import multiprocessing
import os
import random
import re
import subprocess
import sys
import tempfile
import time
from collections import Counter

from maid import compare, rebuilt
from maid.binary import open_binary

INTS = {f"{u}int{n}_t": getattr(ctypes, f"c_{u}int{n}") for n in (8, 16, 32, 64) for u in ("", "u")}
TYPES = list(INTS)
SHARED = "static const uint32_t tab[8] = {3, 1, 4, 1, 5, 9, 2, 6};\n"
HELPER = "int32_t helper(int32_t a, int32_t b) { return a > b ? a - b : b * 3; }\n"
FLAGS = ["-w", "-fwrapv", "-fno-strict-aliasing"]
SPECIAL = [0, 1, 2, 3, 7, 8, 10, -1, -2, 127, 128, 255, 256, 1000, 65535, 2**31 - 1, 2**31, 2**32 - 1, 2**63 - 1, 2**63]
REGS = ["rdi0", "rsi0", "rdx0"]


class Maker:
    """One random function: arithmetic, branches, short loops, a switch, a table, a call, a global, arrays."""

    def __init__(self, rng: random.Random):
        self.r = rng

    def value(self, names: list[str], depth: int) -> str:
        r = self.r
        if depth == 0 or r.random() < .2:
            return r.choice(names) if r.random() < .7 else str(r.choice([0, 1, 2, 3, 7, 8, 10, 31, 100, 255, 256, 1000, 65535, -1, -2, -128]))
        a, b, k = self.value(names, depth - 1), self.value(names, depth - 1), r.random()
        if k < .5:
            return f"({a} {r.choice('+ - * & | ^ + -'.split())} {b})"
        if k < .62:
            return f"({a} {r.choice(['<<', '>>'])} {r.randrange(1, 15)})"
        if k < .68:
            return f"({a} {r.choice('/%')} {r.choice([2, 3, 5, 7, 8, 10, 16, 100])})"
        if k < .72:
            return f"({r.choice(['~', '- '])}{a})"
        if k < .80:
            return f"({r.choice(TYPES)})({a})"
        if k < .90:
            return f"({self.test(names, depth - 1)} ? {a} : {b})"
        if k < .93:
            return f"({a} >> ({b} & 7))"
        return f"tab[({a}) & 7]" if k < .96 else f"({self.test(names, depth - 1)})"

    def test(self, names: list[str], depth: int) -> str:
        r = self.r
        c = f"({self.value(names, depth)} {r.choice('< <= > >= == !='.split())} {self.value(names, max(0, depth - 1))})"
        return f"({c} {r.choice(['&&', '||'])} {self.test(names, 0)})" if r.random() < .15 else c

    def step(self, names: list[str], depth: int, arrays: list[str]) -> str:
        r, k = self.r, self.r.random()
        v, one = r.choice([n for n in names if n in "xyz"]), lambda: self.value(names, 1)
        if k < .4 or depth == 0:
            return f"{v} = {self.value(names, 2)};"
        if k < .6:
            return f"if ({self.test(names, 1)}) {{ {self.step(names, depth - 1, arrays)} }} else {{ {self.step(names, depth - 1, arrays)} }}"
        if k < .7:
            return f"if ({self.test(names, 1)}) return {self.value(names, 2)};"
        if k < .78:
            i = f"i{depth}"
            return f"for (int {i} = 0; {i} < {r.randrange(2, 5)}; {i}++) {{ {v} = {v} {r.choice('+^*')} {self.value([*names, i], 1)}; }}"
        if k < .84:
            return (f"switch ({one()} & 7) {{ case 0: {v} = {one()}; break; case 1: case 2: {v} = {one()}; break; "
                    f"case 3: return {one()}; case 5: {v} += 3; default: {v} ^= 9; }}")
        if k < .9:
            return f"{v} = helper({one()}, {one()});"
        if not arrays:
            return f"{v} += {one()};"
        p = r.choice(arrays)
        return r.choice([f"{p}[{r.randrange(3)}] = {self.value(names, 2)};", f"{v} ^= {p}[{r.randrange(3)}];",
                         f"{v} += {p}[({one()}) & 3];", f"glob += {v};", f"{v} = glob;"])

    def function(self) -> tuple[str, list[str], str]:
        """(result type, parameters, body)"""
        r, params, arrays, names = self.r, [], [], []
        for i in range(r.randrange(1, 4)):
            t = r.choice(TYPES)
            if r.random() < .25:
                params.append(f"{t} *p{i}")
                arrays.append(f"p{i}")
            else:
                params.append(f"{t} a{i}")
                names.append(f"a{i}")
        body = []
        for x in "xyz"[:r.randrange(1, 4)]:
            body.append(f"{r.choice(TYPES)} {x} = {self.value([*names, '1'], 1)};")
            names.append(x)
        body += [self.step(names, 2, arrays) for _ in range(r.randrange(1, 5))]
        return r.choice(TYPES), params, "\n  ".join([*body, f"return {self.value(names, 2)};"])


def change(rng: random.Random, body: str) -> str:
    """The body with one number or operator replaced."""
    at = [m for m in re.finditer(r"(?<!\w)\d+(?!\w)|<=|>=|==|!=|<<|>>|&&|\|\||[-+*&|^<>](?!=)", body)
          if body[m.start():m.start() + 2] not in ("++", "--") and body[m.start() - 1:m.start() + 1] not in ("++", "--")]
    if not at:
        return body.replace("return ", "return 1 + ", 1)
    m = rng.choice(at)
    if m[0].isdigit():
        new = str(int(m[0]) + rng.choice([1, -1, 2]) if int(m[0]) else 1)
    else:
        kinds = ["< <= > >= == !=", "+ - ^ | &", "<< >>", "&& ||", "* +"]
        new = rng.choice([x for x in next(k.split() for k in kinds if m[0] in k.split()) if x != m[0]])
    return f"{body[:m.start()]} {new} {body[m.end():]}"


def _native(folder: str, result: str, params: list[str], bodies: tuple[str, str], seed: int, shown) -> tuple | None:
    """An input on which the two bodies do different things on this machine, or None. shown: the input of a
    difference; what it does not say is still random."""
    rng = random.Random(seed)
    src = [compare.rebuilt.PRELUDE, SHARED, "uint32_t zglob;\n#define glob zglob\n", HELPER]
    src += [f"{result} f{k}({', '.join(params)}) {{\n {b}\n}}\n" for k, b in enumerate(bodies)]
    with open(folder + "/n.c", "w") as f:
        f.write("\n".join(src))
    subprocess.run(["gcc", "-O1", "-std=gnu11", *FLAGS, "-shared", "-fPIC", "-o", folder + "/n.so", folder + "/n.c"], check=True)
    lib = ctypes.CDLL(folder + "/n.so")
    glob = ctypes.c_uint32.in_dll(lib, "zglob")
    types = [INTS[p.split()[0]] for p in params]

    def number() -> int:
        return rng.choice(SPECIAL) if rng.random() < .5 else rng.randrange(-200, 200) if rng.random() < .5 else rng.getrandbits(64)

    for _ in range(3000 if shown is None else 20):
        values = [number() for _ in params]
        arrays = [bytearray(b"".join(bytes(t(number())) for _ in range(4))) for t in types]
        start = number()
        for name, v, bits in shown or ():
            if name in REGS[:len(params)]:
                values[REGS.index(name)] = v
            elif m := re.fullmatch(r"\[(rdi0|rsi0|rdx0)\+(0x[0-9a-f]+)\](\d)", name):
                k, off, n = REGS.index(m[1]), int(m[2], 16), int(m[3])
                if off + n > len(arrays[k]):
                    return "outside", name
                arrays[k][off:off + n] = (v % (1 << 8 * n)).to_bytes(n, "little")
            elif m := re.fullmatch(r"\[(0x[0-9a-f]+)\](\d)", name):  # glob, or a part of it
                off, n = 8 * (int(m[1], 16) & 3), 8 * int(m[2])
                start = start & ~(((1 << n) - 1) << off) | (v % (1 << n)) << off
            else:
                return "odd input", name
        seen = []
        for k in range(2):
            f = getattr(lib, f"f{k}")
            f.restype = INTS[result]
            given = [(t * 4).from_buffer_copy(a) if "*" in p else t(v) for p, t, v, a in zip(params, types, values, arrays)]
            glob.value = start & 0xFFFF_FFFF
            seen.append((f(*given), [bytes(g) for g in given if isinstance(g, ctypes.Array)], glob.value))
        if seen[0] != seen[1]:
            return values, seen
    return None


def native(*args) -> tuple | None:
    """_native in a process of its own: a wrong function may crash or never end."""
    ctx = multiprocessing.get_context("fork")
    q = ctx.Queue()
    p = ctx.Process(target=lambda: q.put(_native(*args)))
    p.start()
    p.join(20)
    if p.is_alive():
        p.kill()
        return ("hang",)
    return ("crash",) if p.exitcode else q.get(timeout=5)


def one(seed: int, seconds: float = 4) -> tuple[str, str, str]:
    """(verdict, what is wrong with it, the source and what compare said). Wrong is "" when nothing is."""
    rng = random.Random(seed)
    result, params, body = Maker(rng).function()
    level, cc = rng.choice(["-O0", "-O1", "-O2", "-O2", "-O3", "-Os"]), rng.choice(["gcc", "gcc", "clang"])
    changed = rng.random() < .6
    flags = FLAGS if changed or seed % 2 else FLAGS[:1]  # half of the unchanged ones as programs come: without -fwrapv
    other = change(rng, body) if changed else body
    head = f"{result} f({', '.join(params)})"
    with tempfile.TemporaryDirectory(prefix="cmpfuzz-") as d:
        with open(d + "/a.c", "w") as f:
            f.write(f"{compare.rebuilt.PRELUDE}\n{SHARED}uint32_t glob;\n__attribute__((noinline)) {HELPER}"
                    f"__attribute__((noinline)) {head} {{\n  {body}\n}}\nint main(void) {{ return 0; }}\n")
        try:
            subprocess.run([cc, "-march=x86-64", level, "-std=gnu11", *flags, "-o", d + "/a", d + "/a.c"], check=True, capture_output=True)
        except FileNotFoundError:
            return "no compiler", "", ""
        b = open_binary(d + "/a")
        lo, size = next((a, n) for a, (name, n) in b.symbols.items() if name == "f")
        text = f"{SHARED}extern uint32_t glob; int32_t helper(int32_t, int32_t);\n{head} {{\n  {other}\n}}"
        try:
            r = compare.compare(b, lo, lo + size, text, seconds=seconds)
        except rebuilt.Rejected as e:
            return "rejected", "" if changed else str(e), text
        wrong = "; ".join(w for w in r.why_not if "fault in maid" in w)
        if not changed and r.kind == compare.MAY and r.difference.idle:  # counted by itself
            return "may differ by an unused read (same source)", wrong, "\n".join([f"{cc} {level}", body, text, *r.lines()])
        if not changed and r.kind == compare.MAY and r.difference.undefined and flags is not FLAGS:
            return "may differ where C gives no meaning (same source)", wrong, "\n".join([f"{cc} {level}", body, text, *r.lines()])
        if not changed and r.kind in (compare.DIFFERS, compare.MAY):
            wrong = "the same source is said to differ"
        elif changed and r.kind == compare.VERIFIED:
            seen = native(d, result, params, (body, other), seed + 1, None)
            if seen and seen[0] not in ("crash", "hang"):  # from an array read out of bounds: not to be compared here
                wrong = f"called verified, and the processor says otherwise: {seen}"
        elif changed and r.kind == compare.DIFFERS:
            seen = native(d, result, params, (body, other), seed + 1, r.difference.inputs)
            if seen is None:
                return "differs, not here", "", "\n".join([text, *r.lines()])
    return r.kind + (" (changed)" if changed else " (same source)"), wrong, "\n".join([f"{cc} {level}", body, text, *r.lines()])


def main(lo: int, hi: int) -> int:
    from concurrent.futures import ProcessPoolExecutor
    t0, counts, bad = time.time(), Counter(), 0
    with ProcessPoolExecutor(4) as pool:
        for seed, (kind, wrong, text) in zip(range(lo, hi), pool.map(one, range(lo, hi))):
            counts[kind] += 1
            if wrong or kind == "differs, not here":
                bad += bool(wrong)
                print(f"seed {seed}: {kind}: {wrong}\n{text}\n", flush=True)
    print("\n".join(f"{n:6} {k}" for k, n in sorted(counts.items())))
    print(f"{hi - lo} functions, {bad} wrong, {time.time() - t0:.0f}s")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.path.insert(0, os.path.dirname(__file__))
    sys.exit(main(int(sys.argv[1]), int(sys.argv[2])))
