"""Values and conditions of one function as a reader of C would write them, for contracts.py.

A value is an expression over the function's inputs (symex.py): `rdi0` is written arg1, a read from memory
`dword[arg1 + 8]`, a call's result by the call, `strlen(arg1)`. A byte or word is unsigned unless it says
signed; 4 and 8 bytes are written alike either way, and the operator says which it is (`<u`, `/u`, `>>u`).
A variable is what it is at the place the line speaks of; one read before something that may have changed
it is "old x". Three things have no such name and get one,
with a line that says what it is: a long or repeated call's result (r1), a value that ways through the code
bring differently (v1 is 0 or 5), and one that changes in a loop (v1 is arg1, then v1 + 1).

Each function here returns None when there is nothing true and short to say; callers then leave it out.
"""

from __future__ import annotations

import random
import re

from . import libsigs
from . import symex as sx
from .binary import escape
from .dataflow import In, Site, Ways, _bare, lowest, reduce, simplest, spread, stack_base
from .inventory import function_starting
from .symex import S, X

SIZE = {1: "byte", 2: "word", 4: "dword", 8: "qword", 16: "16 bytes", 32: "32 bytes"}
MAX_TEXT = 150  # characters of one value or condition: past it, it is not put in words
MAX_STR = 60
MAX_WHEN = 4  # conditions shown for one fact: the last ones passed
MAX_VARS = 40  # named values of one function
INLINE = 36  # a call's result is written as the call when that is no longer than this
_VERSIONED = re.compile(r"@.*$")
_CANARY = ("fs:0x28", "gs:0x14", "gs:0x28")
_LITERAL = re.compile(r'"(?:[^"\\]|\\.)*"')
# names are given once every line is written: until then each is a mark that no text of the program can hold
_MARK = re.compile("\x01([rv])([0-9a-f]+)\x02")
_CALL_MARK = re.compile("\x03([0-9a-f]+)\x04")
_CHARS = frozenset("getopt getopt_long getopt_long_only getc fgetc getchar _IO_getc getc_unlocked fgetc_unlocked getchar_unlocked "
                   "__uflow tolower toupper".split())
# arguments of library functions that are plain numbers of 4 bytes or sizes: never an address
INTS = {k: {int(c) for c in v} for k, v in (r.split(":") for r in """exit:0 _exit:0 _Exit:0 close:0 dup:0 dup2:01 read:0 write:0
open:1 lseek:0 fsync:0 ftruncate:0 fchmod:0 fchown:0 fstat:0 isatty:0 tcgetattr:0 tcsetattr:01 ioctl:0 fcntl:01 fdopen:0 signal:0
kill:01 raise:0 sleep:0 usleep:0 alarm:0 umask:0 putchar:0 fputc:0 putc:0 ungetc:0 toupper:0 tolower:0 strerror:0 error:01 err:0
errx:0 warnc:0 socket:012 bind:0 listen:01 accept:0 connect:0 send:0 recv:0 sendto:0 recvfrom:0 shutdown:01 setsockopt:012
strchr:1 strrchr:1 memchr:1 memset:1 abs:0 srand:0 htonl:0 htons:0 ntohl:0 ntohs:0 waitpid:02 fseek:2 getopt:0 getopt_long:0
gai_strerror:0""".split())}
_SIZES = {k: {int(c) for c in v} for k, v in (r.split(":") for r in """malloc:0 calloc:01 realloc:1 fgets:1 fread:12 fwrite:12
read:2 write:2 memcpy:2 memmove:2 memset:2 memcmp:2 strncmp:2 strncpy:2 snprintf:1 vsnprintf:1""".split())}


def peel(x: X) -> X:
    """What x is a widened or narrowed copy of; (x << 24) >> 24 is one too."""
    while True:
        if x.op in ("zext", "sext", "trunc"):
            x = x.a[0]
        elif x.op in ("ashr", "lshr") and x.a[1].op == "c" and (y := _shifted(x.a[0], x.a[1].a[0])) is not None:
            x = y
        else:
            return x


def _shifted(x: X, n: int) -> X | None:
    """y when x is y << n."""
    k, terms = sx._lin_parts(x)
    return next(iter(terms)) if n and not k and list(terms.values()) == [1 << n] else None


_NOT = {" == ": " != ", " < ": " >= ", " <= ": " > ", " <u ": " >=u ", " <=u ": " >u ", " is one of ": " is none of "}


def _denies(a: str, b: str) -> bool:
    """Do two worded conditions say the opposite of each other?"""
    return any(p in x and x.replace(p, q) == y for x, y in ((a, b), (b, a)) for p, q in _NOT.items()
               if x.count(p) == 1 and " or " not in x and " and " not in x)


def either(ways: list[list[str]], room: int = 320) -> str:
    """What holds when any of several lists of conditions does; "" when one of them is empty or it gets long."""
    # two reads of one variable are two values, but said alike: one way may find it both 0 and not 0
    ways = [list(w) for w in dict.fromkeys(tuple(t for t in w if not any(_denies(t, u) for u in w)) for w in ways)]
    if len(ways) <= 12:
        ways = [list(w) for w in reduce([{t: t for t in w} for w in ways], _denies)] or ways
    if not ways or any(not w for w in ways) or len(ways) > 4:
        return ""
    both = [t for t in ways[0] if all(t in w for w in ways)]
    rest = [[t for t in w if t not in both] for w in ways]
    out = list(both)
    if all(rest):
        ts = [" and ".join(w) for w in rest]
        out.append(ts[0] if len(ts) == 1 else "(" + " or ".join(f"({t})" if " and " in t else t for t in ts) + ")")
    t = " and ".join(out)
    if len(out) == 1 and t.startswith("(") and len(ways) > 1 and not both:
        t = t[1:-1]
    return t if len(t) <= room else " and ".join(both) if both and len(" and ".join(both)) <= room else ""


class Words:
    def __init__(self, p, x):
        self.p, self.b, self.x, self.flow, self.ex = p, p.b, x, x.flow, x.flow.ex
        self.addrs = self._addresses()
        self.sites: dict[int, Site] = {c.at: c for c, _ in x.calls}
        self.memo: dict = {}
        self.regs = {r + "0": f"arg{k + 1}" for k, r in enumerate(p.regs)}
        self.meets: dict[int, str] = {}  # number in a mark -> the meeting's name
        self._num: dict[str, int] = {}
        self._defining = False  # while a named value's own line is written
        self.names: dict[tuple[str, int], str] = {}  # (kind, number in a mark) -> r1, v1, ...
        self.named_calls: dict[int, str] = {}  # call site -> its result's name
        self._busy: set[int] = set()
        self._seen_calls: dict[str, set[int]] = {}
        self._spans: dict[str, tuple[int, int]] = {}
        self.need = p.needs(x)  # which bits of each name anything this function does depends on
        self.changes = p.changes(x)
        self._old: dict[tuple[str, int, int], bool] = {}
        self._ways_to: dict[tuple[int, int], tuple[frozenset[int], bool]] = {}
        for c in sorted(self.sites.values(), key=lambda c: c.at):
            self._seen_calls.setdefault(self.callee(c), set()).add(c.at)

    def bits(self, n: str, w: int) -> int:
        """How many low bits of a meeting matter: 8, 16, 32 or all."""
        k = self.need.get(n, 0).bit_length()
        return next((b for b in (8, 16, 32) if k <= b < w), w)

    def _addresses(self) -> set[int]:
        """Constants this function's code uses as addresses."""
        out: set[int] = set()
        for bl in self.x.body.blocks.values():
            for i in bl.insns:
                if i.mnemonic == "lea" or not self.p.pie:
                    out.update(i.refs)
                    if not self.p.pie:
                        out.update(v for v in i.imms if self.b.section_for(v) is not None)
        return out

    # ------------------------------------------------ constants and places
    def number(self, v: int, w: int, char: bool = False) -> str:
        s = sx.signed(v, w) if w >= 32 else v
        if char and 0x20 <= s < 0x7F:
            return "'" + (chr(s) if chr(s) not in "'\\" else "\\" + chr(s)) + "'"
        if char and s in (9, 10, 13, 0):
            return {9: "'\\t'", 10: "'\\n'", 13: "'\\r'", 0: "'\\0'"}[s]
        if -65536 < s < 10000:
            return str(s)
        return f"{s:#x}" if s >= 0 else f"{v:#x}"

    @staticmethod
    def signed_number(v: int) -> str:
        """A number beside an operator that takes it as signed."""
        return str(v) if abs(v) < 10000 or -1000000 < v < 0 else f"{v:#x}"

    def place(self, a: int) -> str:
        """A fixed address as a name: optind, data_4060."""
        if a in self.b.data_symbols:
            return _VERSIONED.sub("", self.b.data_symbols[a][0])
        n = self.b.name_of(a)
        if n:
            return _VERSIONED.sub("", n)
        g = function_starting(self.b, a)
        return g.name if g is not None else f"data_{a:x}"

    def fixed(self, v: int, w: int) -> bool:
        return w == 64 and v >= 0x400 and (v in self.addrs or not self.p.pie) and self.b.section_for(v) is not None

    def const(self, v: int, w: int, char: bool = False) -> str:
        if self.fixed(v, w):
            sec = self.b.section_for(v)
            s = self.p.text_at(v)
            if s is not None and v not in self.b.data_symbols and "w" not in (sec.flags or "").lower() and not sec.nobits:
                return f'"{escape(s[:MAX_STR])}"...' if len(s) > MAX_STR else f'"{escape(s)}"'
            t = self.place(v)
            return t if self.p.own(v) is not None or self.b.in_code(v) else f"&{t}"
        return self.number(v, w, char)

    # ------------------------------------------------ values
    def val(self, x: X, char: bool = False) -> str | None:
        key = (x, char, self._defining)  # more values may be named in a definition: what had no words may have some there
        if key not in self.memo:
            self.memo[key] = None  # a value made of itself has no words
            t = self._val(x, char)
            self.memo[key] = t if t is None or len(t) <= MAX_TEXT else None
        return self.memo[key]

    def atom(self, x: X, char: bool = False) -> str | None:
        """val, in brackets where it stands beside an operator."""
        t = self.val(x, char)
        return None if t is None else self.wrap(t)

    @staticmethod
    def wrap(t: str) -> str:
        """t in brackets when it has an operator outside its own brackets and strings."""
        depth, quiet, k = 0, False, 0
        bare = _LITERAL.sub('""', t).replace("old ", "").replace("signed byte[", "byte[").replace("signed word[", "word[")
        for k, ch in enumerate(bare):
            if ch in "([":
                depth += 1
            elif ch in ")]":
                depth -= 1
            elif ch == " " and depth == 0:
                quiet = True
        return f"({t})" if quiet and not bare.startswith("16 bytes[") else t

    def span(self, x: X) -> tuple[int, int]:
        """The least and the greatest number the words for x can stand for: from 0 for a byte or a word, signed
        for 4 and 8 bytes. A value that wraps round can be any."""
        op, a, w = x.op, x.a, x.w
        every = (0, sx.mask(w)) if w < 32 else (-(1 << (w - 1)), (1 << (w - 1)) - 1)
        if op == "c":
            v = sx.signed(a[0], w) if w >= 32 else a[0]
            return v, v
        if op == "s":
            if a[0] not in self.flow.meet:
                return every
            if a[0] not in self._spans:
                self._meet_spans(x)
            return self._spans[a[0]]
        if op == "zext":
            lo, hi = self.span(a[0])
            return (lo, hi) if lo >= 0 else (0, sx.mask(a[0].w))
        if op == "sext":
            lo, hi = self.span(a[0])
            half = 1 << (a[0].w - 1)
            return (lo, hi) if hi < half else (-half, half - 1)
        got = None
        if op == "trunc":
            got = self.span(a[0])
        elif op == "and":
            tops = [hi for lo, hi in map(self.span, a) if lo >= 0]
            got = (0, min(tops)) if tops else None
        elif op in ("lshr", "ashr") and a[1].op == "c" and a[1].a[0]:
            lo, hi = self.span(a[0])
            if op == "lshr" and lo < 0:
                lo, hi = 0, sx.mask(w)
            got = (lo >> a[1].a[0], hi >> a[1].a[0]) if op == "lshr" or w >= 32 else None
        elif op == "ite":
            (p, q), (r, t) = self.span(a[1]), self.span(a[2])
            got = min(p, r), max(q, t)
        elif op == "lin":
            got = self._wide(x)
        elif op in ("udiv", "urem", "sdiv", "srem"):
            lo, hi = self.span(a[0] if op[0] == "u" else self._dividend(a[0]))
            top = max(-lo, hi)
            got = (0, hi) if lo >= 0 and self.span(a[1])[0] >= 0 else None if op[0] == "u" else (-top, top)
        return got if got is not None and every[0] <= got[0] and got[1] <= every[1] else every

    def _wide(self, x: X) -> tuple[int, int]:
        """The span of a sum as if nothing wrapped round."""
        lo = hi = sx.signed(x.a[0], x.w)
        for t, c in x.a[1]:
            c = sx.signed(c, x.w)
            p, q = sorted(c * k for k in self.span(t))
            lo, hi = lo + p, hi + q
        return lo, hi

    def _meet_spans(self, x: X) -> None:
        """The spans of a meeting and of those that meet in it: each holds all that comes in, starting from
        nothing and growing until they fit, in few steps."""
        rows: dict[str, tuple[int, list[X]]] = {}
        todo = [x]
        while todo:
            y = todo.pop()
            if y.a[0] in rows or y.a[0] in self._spans:
                continue
            k = self.bits(y.a[0], y.w)
            memo: dict = {}
            rows[y.a[0]] = k, [lowest(v, k, memo) for _, v in self.flow.meet[y.a[0]]]
            todo += [z for v in rows[y.a[0]][1] for z in sx._walk(v) if z.op == "s" and z.a[0] in self.flow.meet]
        self._spans.update({n: (0, 0) for n in rows})
        steps = sorted({0, *(sgn * (1 << b) - (sgn > 0) for b in (7, 8, 15, 16, 31, 32, 63) for sgn in (1, -1))})
        for turn in range(40):
            grew = False
            for n, (k, vs) in rows.items():
                lo, hi = self._spans[n]
                got = [self.span(v) for v in vs]
                p, q = min([lo, *(g[0] for g in got)]), max([hi, *(g[1] for g in got)])
                if (p, q) != (lo, hi):
                    if turn > 2:
                        p = max((s for s in steps if s <= p), default=-(1 << 63)) if p < lo else p
                        q = min((s for s in steps if s >= q), default=(1 << 63) - 1) if q > hi else q
                    self._spans[n], grew = (p, q), True
            if not grew:
                return
        self._spans.update({n: (-(1 << 63), (1 << 63) - 1) for n in rows})

    def signed(self, t: str, w: int) -> str:
        """Words for a byte or word, taken as a signed one."""
        n = SIZE[w // 8]
        whole = self.wrap(t) == t
        if whole and t.startswith(f"({n})"):
            return f"(signed {t[1:]}"
        if whole and re.match(rf"(old )?{n}\[", t):
            return t.replace(f"{n}[", f"signed {n}[", 1)
        return f"(signed {n}){self.wrap(t)}"

    def _whole(self, y: X) -> bool:
        """Is what y names 4 bytes, as far as this function uses it, though a register holds 8?"""
        if y.op != "s":
            lo, hi = self.span(y)
            return lo >= -(1 << 31) and hi < 1 << 32
        n = y.a[0]
        return n.startswith(("ret@", "?")) and n not in self.flow.meet or self.need.get(n, 0).bit_length() <= 32

    def _val(self, x: X, char: bool) -> str | None:
        op, a, w = x.op, x.a, x.w
        if op == "c":
            return self.const(a[0], w, char)
        if op == "s":
            return self._sym(a[0], w)
        if op == "zext":
            return self.val(a[0], char)
        if op == "sext":
            y, k = a[0], a[0].w
            if k >= 32 or self.span(y)[1] < 1 << (k - 1):
                return self.val(y, char)
            z = lowest(y.a[0], k) if y.op == "trunc" else y
            z = y.a[0] if z is y and y.op == "trunc" else z
            if z.w >= 32 and self.span(z)[0] >= -(1 << (k - 1)) and self.span(z)[1] < 1 << (k - 1):
                return self.val(z, char)
            t = self.val(y, char)
            return None if t is None else self.signed(t, k)
        if op == "trunc":
            y = lowest(a[0], w)
            y = a[0] if y is x else y
            if y.w == w:
                return self.val(y, char)
            if w == 1:
                t = self.atom(y)
                return None if t is None else f"{t} & 1"
            t = self.val(y, char)
            if t is None or w not in (8, 16, 32):
                return None
            lo, hi = self.span(y)
            fits = self._whole(y) if w == 32 else lo >= 0 and hi <= sx.mask(w)
            return t if fits else f"({SIZE[w // 8]}){self.wrap(t)}"
        if w in (8, 16) and op in ("lin", "mul", "shl", "xor") and (op != "lin" or not self._fits(x)):
            t = self.plain(x, char)
            return t if t is None or op == "xor" and not t.startswith("~") else f"({SIZE[w // 8]})({t})"
        return self.plain(x, char)

    def _fits(self, x: X) -> bool:
        lo, hi = self._wide(x)
        return lo >= 0 and hi <= sx.mask(x.w)

    def plain(self, x: X, char: bool = False) -> str | None:
        """An operation in words, without saying that a byte or word wraps round."""
        op, a, w = x.op, x.a, x.w
        if op == "lin":
            return self._divided(x) or self._sum(x)
        if op == "ite":
            c, p, q = self.cond(a[0]), self.val(a[1], char), self.val(a[2], char)
            return None if None in (c, p, q) else f"({c} ? {p} : {q})"
        if op in ("eq", "ne", "ult", "ule", "slt", "sle", "lnot", "land", "lor"):
            c = self.cond(x)
            return f"({c})" if c else None
        d = self._divided(x)
        if d:
            return d
        if op in ("sdiv", "udiv", "srem", "urem"):
            p, q = self.atom(self._dividend(a[0])), self.atom(a[1])
            u = "u" if op[0] == "u" and not all(self.span(k)[0] >= 0 for k in (self._dividend(a[0]), a[1])) else ""
            return None if None in (p, q) else f"{p} {'/' if 'div' in op else '%'}{u} {q}"
        if op in ("umulh", "smulh"):  # the upper 64 bits of the 128 a multiplication gives
            p, q = self.atom(a[0]), self.atom(a[1])
            u = "u" if op[0] == "u" else ""
            return None if None in (p, q) else f"({p} *{u} {q}) >>{u} {w}"
        sym = {"and": "&", "or": "|", "xor": "^", "mul": "*", "shl": "<<", "lshr": ">>", "ashr": ">>"}.get(op)
        if sym is None:
            return None
        if op == "xor" and any(k.op == "c" and k.a[0] == sx.mask(w) for k in a):
            p = self.atom(next(k for k in a if not (k.op == "c" and k.a[0] == sx.mask(w))))
            return None if p is None else f"~{p}"
        if op == "lshr" and w >= 32 and self.span(a[0])[0] < 0:
            sym = ">>u"
        p, q = self.atom(sx.ext("sext", a[0], 32) if op == "ashr" and w < 32 else a[0]), self.atom(a[1])
        if a[0].op == "c" and op in ("and", "or", "xor", "mul"):
            p, q = q, p
        return None if None in (p, q) else f"{p} {sym} {q}"

    def _sum(self, x: X) -> str | None:
        a, w = x.a, x.w
        parts, k = [], sx.signed(a[0], w)
        if self.fixed(a[0], w):
            parts.append(("+", self.const(a[0], w)))
            k = 0
        for t, c in sorted(a[1], key=lambda r: sx.signed(r[1], w) < 0):
            sc = sx.signed(c, w)
            s = self.atom(t)
            if s is None:
                return None
            parts.append(("-" if sc < 0 else "+", s if abs(sc) == 1 else f"{s}*{self.number(abs(sc), 64)}"))
        if k:
            parts.append(("-" if k < 0 else "+", self.number(abs(k), 64)))
        return ("-" if parts[0][0] == "-" else "") + parts[0][1] + "".join(f" {s} {t}" for s, t in parts[1:])

    @staticmethod
    def _dividend(n: X) -> X:
        """cdq; idiv writes the dividend as (x >> 31) * 2^32 + x: that is x."""
        if n.op == "lin" and n.a[0] == 0 and len(n.a[1]) == 2:
            for (_, cp), (q, cq) in (n.a[1], n.a[1][::-1]):
                if cq == 1 and cp == 1 << (n.w // 2) and q.op == "zext":
                    return q.a[0]
        return n.a[0] if n.op in ("zext", "sext") else n

    def _divided(self, x: X) -> str | None:
        """A division by a constant, which compilers write as a multiplication and shifts: checked on
        many values of either sign, not matched by shape."""
        if x.w not in (32, 64) or x.depth > 16:
            return None
        y = None
        for k in sx._walk(x):
            if k.op in ("lshr", "ashr") and k.a[0].op == "lin" and k.a[0].a[0] == 0 and len(k.a[0].a[1]) == 1 \
                    and k.a[0].a[1][0][1] >= 1 << 28:
                y = k.a[0].a[1][0][0]
                break
            if k.op in ("umulh", "smulh") and k.a[1].op == "c":
                y = k.a[0]
                break
        while y is not None and (y.op in ("zext", "sext") or y.op == "lshr" and y.a[1].op == "c" and x.w == 64):
            y = y.a[0]  # an even divisor's twos are shifted out first
        if y is None or y.w not in (32, 64) or y.w > x.w or x.syms() != y.syms():
            return None
        e = sx.subst(x, {y: S("divided", y.w)})
        name = self.atom(y)
        if e.syms() != {"divided"} or name is None:
            return None
        w = y.w

        def at(v: int) -> int:
            return sx.ev(e, sx.Env(1, {"divided": v & sx.mask(w)}))

        big, rng = (1 << (w - 2)) - 1, random.Random(1)
        tests = [0, 1, 2, 3, 5, 7, 9, 10, 11, 59, 60, 99, 100, 101, 1000, 12345, big, big - 1, big - 77] + \
            [rng.randrange(1 << (w - 2)) for _ in range(40)]
        below = [] if self.span(y)[0] >= 0 else [-v for v in tests if v] + [-(1 << (w - 1))]

        def says(op: str, f) -> str | None:
            """f gives the magnitude for a magnitude: the operator, when it holds for every value tried."""
            if any(at(v) != f(v) for v in tests):
                return None
            if all(at(v) == -f(-v) & sx.mask(x.w) for v in below):
                return op
            return op + "u" if all(at(v) == f(v & sx.mask(w)) for v in below) else None

        q = at(big)
        for d in ((round(big / q) + k for k in (0, -1, 1)) if 0 < q <= big else ()):
            if d > 1 and (o := says("/", lambda v: v // d)):
                return f"{name} {o} {d}"
        for d in range(2, 1001):  # a remainder: x - x / d * d
            if at(d) == 0 and at(d - 1) == d - 1 and at(d + 1) == 1 and (o := says("%", lambda v: v % d)):
                return f"{name} {o} {d}"
        return None

    def _sym(self, n: str, w: int) -> str | None:
        if n in self.regs:
            return self.regs[n]
        if n.startswith("!"):
            t = self.at(*self.ex.loads[n[1:]][:2])
            return f"old {t}" if t else None
        if n in self.ex.loads:
            a, size, _ = self.ex.loads[n]
            if a.op == "c" and size == 8 and a.a[0] in self.b.relative_slots:
                sec = self.b.section_for(a.a[0])  # a pointer the loader writes once and then makes read-only
                if sec is not None and sec.name in (".got", ".data.rel.ro", ".rodata"):
                    v = self.b.relative_slots[a.a[0]]
                    return self.const(v, 64) if self.fixed(v, 64) or self.p.own(v) is not None else f"&{self.place(v)}"
            return self.at(a, size)
        if n.startswith("ret@"):
            return self.result(int(n[4:], 16))
        if n in self.flow.meet:
            return self._meeting(n)
        return None

    def then(self, v: X, blk: int, at: int) -> X:
        """v as it is said at one place: what was read from memory that may have changed since is "old x" there."""
        sub = {k: S("!" + k.a[0], k.w) for k in sx._walk(v) if k.op == "s" and k.a[0] in self.ex.loads and self._stale(k.a[0], blk, at)}
        return sx.subst(v, sub) if sub else v

    def _stale(self, n: str, blk: int, at: int) -> bool:
        """Can what was read into n have changed on a way from there to the place at in blk?"""
        key = (n, blk, at)
        if key not in self._old:
            self._old[key] = False
            a, size, read = self.ex.loads[n]
            b0 = self.x.owner.get(read)
            got = any(self._stale(k, blk, at) for k in a.syms() if k in self.ex.loads)
            if not got and b0 is not None and not (a.op == "c" and self.p.fixed_data(a.a[0])):
                if b0 == blk and read < at:
                    got = any(b == blk and read < c < at and hits(a, size) for c, b, hits in self.changes)
                else:
                    mid, again = self._between(b0, blk)
                    got = any((b in mid or b == b0 and c > read or b == blk and (c < at or again and c != at)) and hits(a, size)
                              for c, b, hits in self.changes)
            self._old[key] = got
        return self._old[key]

    def _between(self, b0: int, blk: int) -> tuple[frozenset[int], bool]:
        """(blocks on the ways from b0 to blk that do not come through b0 again, whether blk comes round to itself)."""
        if (b0, blk) not in self._ways_to:
            blocks = self.x.body.blocks

            def spread_out(start: int, step: str) -> set[int]:
                seen, todo = set(), [start]
                while todo:
                    for k in getattr(blocks[todo.pop()], step):
                        if k != b0 and k not in seen and k in blocks:
                            seen.add(k)
                            todo.append(k)
                return seen

            fore, back = spread_out(b0, "succs"), spread_out(blk, "preds")
            self._ways_to[(b0, blk)] = frozenset(fore & back - {blk}), blk != b0 and blk in back
        return self._ways_to[(b0, blk)]

    def _mark(self, kind: str, n: str) -> str:
        if n not in self._num:
            self._num[n] = len(self._num)
            self.meets[self._num[n]] = n
        return f"\x01{kind}{self._num[n]:x}\x02"

    def _meeting(self, n: str) -> str | None:
        """The name of a value ways bring differently; its own text when they all bring one."""
        rows = self.flow.meet[n]
        if not rows:
            return None
        if len({y for _, y in rows}) == 1:
            return self.val(rows[0][1])
        ts = {None} if any(k in self.flow.meet for _, y in rows for k in y.syms()) else {self.val(y) for _, y in rows}
        if len(ts) == 1 and None not in ts:  # one variable, read on each way
            return ts.pop()
        # a value that says what a named one is gets a name too, past the number that lines may name by themselves:
        # "v7 is 0, then each time round a value this view cannot put in words" says nothing of the loop
        if len(self._num) >= (2 if self._defining else 1) * MAX_VARS and n not in self._num or self._hollow(n):
            return None
        return self._mark("v", n)

    def _hollow(self, n: str) -> bool:
        """Is there nothing to say about any way into a meeting?"""
        seen, todo = {n}, [n]
        while todo:
            for _, y in self.flow.meet[todo.pop()]:
                ns = y.syms()
                more = [k for k in ns if k in self.flow.meet]
                if more and y.op != "s" or not more and self.val(y) is not None:
                    return False
                todo += [k for k in more if k not in seen]
                seen.update(more)
        return True

    def at(self, a: X, size: int) -> str | None:
        """What memory at a is called: dword[arg1 + 0x10], optind, local_40."""
        w = SIZE.get(size, f"{size} bytes")
        if a.op == "c":
            v = a.a[0]
            got, sec = self.b.got_names.get(v), self.b.section_for(v)
            if got:  # an import's slot holds its address; a copied variable (stderr) is the variable
                n = _VERSIONED.sub("", got)
                return n if sec is not None and sec.nobits else "&" + n
            return self.place(v) if v in self.b.data_symbols or sec is not None else None
        sb = stack_base(a)
        if sb is not None:
            if sb[0].op == "s" and sb[1] >= 8 and sb[2] and self.b.bitness == 64:
                k = (sb[1] - 8) // 8 + (1 if self.p.win else len(self.p.regs) + 1)
                if self.p.win or sb[1] % 8 == 0 and size <= 8 and self.p.counted(self.x):
                    return f"arg{k}"
                return f"{w}[stack + {sb[1] - 8:#x}]" if sb[1] > 8 else f"{w}[stack]"
            return f"local_{-sb[1]:x}" if sb[2] and sb[1] < 0 else None
        t = self.val(a)
        if t is None:
            return None
        if re.fullmatch(r"&\w+", t):
            return t[1:]
        return f"{w}[{t}]"

    # ------------------------------------------------ calls
    def callee(self, c: Site) -> str:
        if c.target is not None:
            g = self.p.own(c.target)
            if g is not None:
                return g.name
        if c.name:
            return _VERSIONED.sub("", c.name)
        if c.target is not None:
            return f"sub_{c.target:x}"
        t = self.val(c.through) if c.through is not None else None
        return f"(*{t})" if t else "(*a pointer)"

    def args(self, c: Site) -> str:
        blk = self.x.owner.get(c.at)
        n, sure = self.p.takes(c)
        if n is None:
            return "..."
        name = "" if self.p.own(c.target) is not None else _VERSIONED.sub("", c.name or "")
        out = []
        for j in range(n):
            if j >= len(c.args):
                out.append(self._stacked(c, j - len(c.args)) or "?")
                continue
            v = self.then(c.args[j], blk, c.at)
            if v.op == "c" and (j in INTS.get(name, ()) or j in _SIZES.get(name, ())):
                out.append(self.number(v.a[0] & (sx.mask(32) if j in INTS.get(name, ()) else sx.mask(64)), 32 if j in INTS.get(name, ()) else 64,
                                       libsigs.CHAR_ARG.get(name) == j))
                continue
            out.append(self.vague(v, libsigs.CHAR_ARG.get(name) == j))
        if not sure:
            out.append("...")
        return ", ".join(out)

    def _stacked(self, c: Site, k: int) -> str | None:
        return self.vague(c.stack[k]) if k < len(c.stack) else None

    def vague(self, v: X, char: bool = False) -> str:
        """A value, or the few it can be ("0 or 1"), or "?"."""
        rows = self.flow.sources(v, 4)
        if rows and len(rows) > 1:
            ts = list(dict.fromkeys(self.val(y, char) if y.op == "c" else "?" for y in rows))
            if "?" not in ts and None not in ts and len(ts) <= 3 and sum(map(len, ts)) < 110:
                return " or ".join(ts)
        t = self.plain(v, char) if v.w in (8, 16) and v.op in ("lin", "mul", "shl", "xor") else self.val(v, char)
        if t is not None and len(t) <= MAX_TEXT:
            return t
        sb = stack_base(v)
        if sb is not None and sb[1] < 0:
            return f"&local_{-sb[1]:x}" if sb[2] else f"&local_{-sb[1]:x}[?]"
        return "?"

    def call(self, c: Site) -> str:
        t = f"{self.callee(c)}({self.args(c)})"
        return t if len(t) <= 260 else f"{self.callee(c)}(...)"

    def result(self, at: int) -> str | None:
        """A call's result: the call itself when it is short and nothing else reads the same, else r1, r2, ..."""
        c = self.sites.get(at)
        if c is None:
            return None
        if at in self._busy:
            return self._mark("r", f"ret@{at:#x}")
        if len(self._seen_calls.get(self.callee(c), ())) == 1:
            self._busy.add(at)
            try:
                t = self.call(c)
            finally:
                self._busy.discard(at)
            if len(_MARK.sub("v1", t)) <= INLINE and "?" not in _LITERAL.sub("", t) and "..." not in t and " or " not in t:
                return t
        return self._mark("r", f"ret@{at:#x}")

    # ------------------------------------------------ conditions
    def _charish(self, x: X) -> bool:
        x = peel(x)
        if x.w == 8:
            return True
        if x.op == "s" and x.a[0].startswith("ret@"):
            c = self.sites.get(int(x.a[0][4:], 16))
            return c is not None and self.p.own(c.target) is None and _VERSIONED.sub("", c.name or "") in _CHARS
        if x.op == "s" and x.a[0] in self.flow.meet:
            rows = [peel(y) for _, y in self.flow.meet[x.a[0]]]
            rows = [y for y in rows if y.op != "c" and y is not x]
            return bool(rows) and all(y.op == "s" and y.a[0] not in self.flow.meet and self._charish(y) for y in rows)
        return False

    def cond(self, c, flip: bool = False) -> str | None:
        if isinstance(c, In):
            return self._cases(c)
        if any(n.startswith(_CANARY) for n in c.syms()):
            return None
        op = c.op
        if op == "lnot":
            return self.cond(c.a[0], not flip)
        if op in ("land", "lor"):
            p, q = self.cond(c.a[0], flip), self.cond(c.a[1], flip)
            word = "and" if (op == "land") != flip else "or"
            return None if None in (p, q) else f"({p} {word} {q})"
        if op == "eq":
            return self._multiple(c, flip) or self._equal(c.a[0], "!=" if flip else "==")
        if op in ("ult", "ule", "slt", "sle"):
            a, b = c.a
            if op[0] == "u":
                r = self._multiple(c, flip) or self._range(a, b, op == "ule", flip)
                if r:
                    return r
            sym = {("lt", False): "<", ("le", False): "<=", ("lt", True): ">=", ("le", True): ">"}[(op[1:], flip)]
            ch = any(k.op == "c" and 0x20 <= k.a[0] < 0x7F for k in (a, b)) and (self._charish(a) or self._charish(b))
            u = op[0] == "u"
            if a.w < 32 and not u:
                a, b = sx.ext("sext", a, 32), sx.ext("sext", b, 32)
            if a.op == "c":  # 5 < x reads better as x > 5
                a, b, sym = b, a, {"<": ">", "<=": ">=", ">=": "<=", ">": "<"}[sym]
            mark, wide = "", [self._widened(k) for k in (a, b)]
            if a.w >= 32 and (True in wide or u and min(self.span(a)[0], self.span(b)[0]) < 0):
                # an unsigned int in a signed comparison of 8 bytes: the same as an unsigned one, or said so
                mark = "u" if u or min(self.span(a)[0], self.span(b)[0]) >= 0 else ""
            p = self.atom(a)
            if b.op != "c" or self.fixed(b.a[0], b.w):
                q = self.atom(b)
            else:
                v = b.a[0] if u else sx.signed(b.a[0], b.w)
                q = self.number(v, b.w, ch) if 0 <= v < 1 << (b.w - 1) else f"{v:#x}" if v >= 10000 else self.signed_number(v)
            if None in (p, q):
                return None
            if True in wide and not mark:
                p, q = (f"(unsigned){self.wrap(t)}" if k else t for t, k in zip((p, q), wide))
            return f"{p} {sym}{mark} {q}"
        if op != "c" and c.w == 1:
            t = self.val(c)
            return None if t is None else f"{self.wrap(t)} {'==' if flip else '!='} 0"
        return None

    @staticmethod
    def solved(t: X, v: int) -> tuple[X, int]:
        """t == v, said of what t was made from: (byte)(c - 99) == 3 is c == 102."""
        while True:
            if t.op in ("zext", "sext"):
                y = t.a[0]
                if (v if t.op == "zext" else sx.C(v & sx.mask(y.w), y.w).a[0]) != (v if t.op == "zext" else v & sx.mask(y.w)) \
                        or t.op == "zext" and v > sx.mask(y.w) \
                        or t.op == "sext" and sx.signed(v & sx.mask(y.w), y.w) & sx.mask(t.w) != v:
                    return t, v
                if t.op == "sext" and y.w < 32 and v >> (y.w - 1) & 1:
                    return t, v  # x == -5 of a signed byte, not 251
                t, v = y, v & sx.mask(y.w)
                continue
            if t.op in ("ashr", "lshr") and t.a[1].op == "c" and (y := _shifted(t.a[0], n := t.a[1].a[0])) is not None and \
                    sx.shift(t.op, sx.C(v << n & sx.mask(t.w), t.w), t.a[1]).const == v:
                t, v = lowest(y, t.w - n), v & sx.mask(t.w - n)
                continue
            k, terms = sx._lin_parts(lowest(t.a[0] if t.op == "trunc" else t, t.w))
            if len(terms) == 1 and (m := next(iter(terms.values()))) > 1 and m & (m - 1) == 0 and (v - k) % m == 0:
                n = m.bit_length() - 1  # y << n == v: the bits of y that are left
                v, t = ((v - k) & sx.mask(t.w)) >> n, lowest(next(iter(terms)), t.w - n)
                continue
            if len(terms) != 1 or not k or next(iter(terms.values())) != 1:
                return t, v
            t, v = lowest(next(iter(terms)), t.w), (v - k) & sx.mask(t.w)

    def _widened(self, x: X) -> bool:
        """4 bytes taken as unsigned into 8, that would be negative read as signed: the words show only the 4."""
        while x.op == "zext" and x.a[0].w >= 32:
            x = x.a[0]
            if x.op != "zext":
                return self.span(x)[0] < 0
        return False

    def _equal(self, d: X, sym: str) -> str | None:
        """d == 0, where d is one side of the comparison minus the other."""
        w = d.w
        c, terms = sx._lin_parts(d)
        ts = list(terms.items())
        if len(ts) == 1 and (ts[0][1] in (1, sx.mask(w)) or ts[0][1] & (ts[0][1] - 1) == 0 and c % ts[0][1] == 0):
            t, k = ts[0]
            v = (-c if k != sx.mask(w) else c) & sx.mask(w)
            if k not in (1, sx.mask(w)):
                n = k.bit_length() - 1
                t, v = lowest(t, w - n), v >> n
            inner = peel(t)
            if inner.w == 1 and inner.op != "s" and v in (0, 1):
                return self.cond(inner, flip=(v == 0) == (sym == "=="))
            t, v = self.solved(t, v)
            if t.op == "trunc" and t.w < 32 and v < 1 << (t.w - 1) and t.a[0].w >= 32 and \
                    self.span(t.a[0])[0] >= -(1 << (t.w - 1)) and self.span(t.a[0])[1] <= sx.mask(t.w):
                t = t.a[0]  # its low byte is v only when it is v
            p = self.atom(t)
            q = self.const(v, t.w) if self.fixed(v, t.w) else self.number(v, t.w, self._charish(t) and v != 0)
            return None if p is None else f"{p} {sym} {q}"
        left = {t: k for t, k in ts if sx.signed(k, w) > 0}
        right = {t: -k & sx.mask(w) for t, k in ts if sx.signed(k, w) < 0}
        if left and right:
            off = sx.signed(c, w)
            p = self.val(sx._mk_lin(off if off > 0 else 0, left, w))
            q = self.val(sx._mk_lin(-off if off < 0 else 0, right, w))
            return None if None in (p, q) else f"{p} {sym} {q}"
        p = self.atom(d)
        return None if p is None else f"{p} {sym} 0"

    def _range(self, a: X, b: X, incl: bool, flip: bool) -> str | None:
        """x - 48 <u 10, the way compilers write 48 <= x <= 57."""
        if b.op != "c":
            return None
        inner = a
        while inner.op == "zext":
            inner = inner.a[0]
        c, terms = sx._lin_parts(lowest(inner.a[0] if inner.op == "trunc" else inner, inner.w))
        c &= sx.mask(inner.w)
        lo = -c & sx.mask(inner.w)
        hi = lo + b.a[0] - (0 if incl else 1)
        if c == 0 or len(terms) != 1 or next(iter(terms.values())) != 1 or hi >= 1 << (inner.w - (inner.w >= 32)) or lo > hi:
            return None
        t = lowest(next(iter(terms)), inner.w)
        p, ch = self.atom(t), self._charish(t)
        if p is None:
            return None
        q, r = self.number(lo, inner.w, ch), self.number(hi, inner.w, ch)
        return f"({p} < {q} or {p} > {r})" if flip else f"{q} <= {p} <= {r}"

    def _multiple(self, c: X, flip: bool) -> str | None:
        """x * k (turned by some bits) below a bound, the way compilers write x % 100 == 0: checked on many
        values, not matched by shape."""
        if c.op != "eq" and c.a[1].op != "c" or c.a[0].w not in (32, 64) or c.depth > 20:
            return None
        ys = {t for k in sx._walk(c.a[0]) if k.op == "lin" and len(k.a[1]) == 1 for t, m in k.a[1]
              if 1 << 24 < m < sx.mask(k.w) >> 24 << 24 and (c.op != "eq" or k.a[0] == 0)}
        if len(ys) != 1:
            return None
        y = ys.pop()
        y = y.a[0] if y.op in ("zext", "sext") else y
        e = sx.subst(c, {y: S("multiple", y.w)})
        name = self.atom(y)
        if e.syms() != {"multiple"} or name is None:
            return None

        def at(v: int) -> bool:
            return bool(sx.ev(e, sx.Env(1, {"multiple": v & sx.mask(64)})))

        d = next((v for v in range(1, 1025) if at(v)), None)
        rng, half = random.Random(1), 1 << (y.w - 1)
        if d is None or d == 1 or not at(0):
            return None
        some = [rng.randrange(half) for _ in range(40)]
        if any(at(v) != (v % d == 0) for v in [*range(2 * d + 2), *some, *(v - v % d for v in some)]):
            return None
        low = [-v for v in range(1, 2 * d + 2)] + [v % d - v for v in some]  # below zero, or far above it
        signs = self.span(y)[0] < 0
        if not signs or all(at(v) == (v % d == 0) for v in low):
            return f"{name} % {d} {'!=' if flip else '=='} 0"
        if all(at(v) == ((v & sx.mask(y.w)) % d == 0) for v in low):
            return f"{name} %u {d} {'!=' if flip else '=='} 0"
        return None

    def _cases(self, c: In) -> str | None:
        rows = [self.solved(c.value, v) for v in c.cases]
        if not rows or len(rows) > 12 or len({t for t, _ in rows}) != 1:
            return None
        t = rows[0][0]
        p, ch = self.atom(t), self._charish(t)
        if p is None:
            return None
        ts = [self.number(v, t.w, ch) for _, v in rows]
        if len(ts) == 1:
            return f"{p} {'!=' if c.no else '=='} {ts[0]}"
        return f"{p} is {'none' if c.no else 'one'} of {', '.join(ts)}"

    @staticmethod
    def _pin(c) -> tuple[X, list[int]] | None:
        """(value, what it can be) when a condition says what a value equals."""
        if isinstance(c, In):
            t = c.value
            while t.op == "zext":
                t = t.a[0]
            if not c.cases or c.rest or c.no:
                return None
            k, terms = sx._lin_parts(t)
            if len(terms) == 1 and (y := next(iter(terms))) is not t and terms[y] == 1:  # a jump table counts from its first case
                return y, [(v - k) & sx.mask(t.w) for v in c.cases]
            return t, c.cases
        if isinstance(c, X) and c.op == "eq":
            k, terms = sx._lin_parts(c.a[0])
            if len(terms) == 1:
                t, n = next(iter(terms.items()))
                if n in (1, sx.mask(t.w)):
                    return t, [(-k if n == 1 else k) & sx.mask(t.w)]
                m = n.bit_length() - 1
                if n == 1 << m and k % n == 0:
                    return lowest(t, t.w - m), [(-k & sx.mask(t.w)) >> m]
        return None

    def settled(self, y: X, conds: list[tuple[object, int]]) -> X:
        """y, as the constant that the conditions passed say it is: return r after if (r == 0)."""
        for c, _ in conds:
            q = self._pin(c)
            if q is not None and len(q[1]) == 1 and y.syms() and y.syms() == q[0].syms():
                z = sx.subst(y, {q[0]: sx.C(q[1][0], q[0].w)})
                if z.op == "c":
                    return z
        return y

    def pinned(self, y: X, conds: list[tuple[object, int]]) -> X | None:
        """y, with what a loop carried written as what an equality passed on the way out says it is:
        after if (v + 4 == arg1 + arg2*4), v + 4 is arg1 + arg2*4. Only by what the loop cannot have changed."""
        def carried(x: X) -> bool:
            return any(n in self.flow.meet and int(n.rsplit("~", 1)[1], 16) in self.x.body.loop for n in x.syms())

        if not carried(y):
            return None
        for c, _ in conds:
            if not isinstance(c, X) or c.op != "eq":
                continue
            d = c.a[0]
            k, terms = sx._lin_parts(d)
            for t, n in terms.items():
                if n not in (1, sx.mask(d.w)) or not carried(t):
                    continue
                rest = sx._mk_lin(k, {u: m for u, m in terms.items() if u is not t}, d.w)  # n*t + rest == 0
                e = sx.neg(rest) if n == 1 else rest
                if not all(q.endswith("0") and q[:-1] in sx.GPR64 for q in e.syms()):
                    continue
                z = sx.subst(y, {t: e})
                if z is not y and not carried(z):
                    return z
        return None

    def _implied(self, c, at: int, pins: list[tuple[X, list[int], int]]) -> bool:
        """Does another condition, that a value equals something, already say this one?"""
        if isinstance(c, X):
            for t, vs, a in pins:
                if a != at and all(sx.subst(c, {t: sx.C(v, t.w)}).const == 1 for v in vs):
                    return True
        return False

    def texts(self, conds: list[tuple[object, int]]) -> list[str]:
        """Branch conditions in the order they were passed, in words; those with none are left out."""
        rows: dict[int, str | None] = {}
        pins = [(*q, at) for c, at in conds if (q := self._pin(c))]
        for c, at in conds:
            if pins and self._implied(c, at, pins):
                continue
            t = self._ways(c) if isinstance(c, Ways) else self.cond(self.tested(c, at))
            if at in rows and rows[at] != t:
                t = None  # one branch passed both ways, in a loop: neither holds throughout
            rows.pop(at, None)
            rows[at] = t
        return list(dict.fromkeys(t for t in rows.values() if t))

    def any_of(self, ways: list[list[tuple[object, int]]], room: int = 320) -> str:
        """What holds when one of several lists of conditions does; "" when that is nothing, or long."""
        ways = [w for way in ways for w in spread(way)]
        ways = simplest(ways) if len(ways) <= 24 else ways
        return either([self.texts(w)[-MAX_WHEN:] for w in ways], room)

    def tested(self, c, at: int):
        """A condition as it is said at the branch that tests it."""
        blk = self.x.owner.get(at)
        if blk is None or isinstance(c, Ways):
            return c
        return In(self.then(c.value, blk, at), c.cases, c.rest, c.no) if isinstance(c, In) else self.then(c, blk, at)

    def _ways(self, c: Ways) -> str | None:
        t = self.any_of(c.ways, 160)
        return f"({t})" if t and " or " in t else t

    def _gone(self, y: X) -> bool:
        """What a library call left in a register it may overwrite: no compiled code reads that."""
        m = re.fullmatch(r"\?clobbered \w+@(0x[0-9a-f]+)", y.a[0]) if y.op == "s" else None
        c = self.sites.get(int(m[1], 16)) if m else None
        return c is not None and c.name is not None and self.p.own(c.target) is None

    # ------------------------------------------------ names, once every line is written
    def define(self, name: str) -> str | None:
        """What a named value is, for its own line."""
        rows = self.flow.meet[name]
        t = int(name.rsplit("~", 1)[1], 16)
        first, later, vague = [], [], False
        for p, y in rows:
            if self._gone(y):
                continue
            y = lowest(y, self.bits(name, y.w))
            if self._gone(_bare(y)[0]):
                continue  # the low part of what a library call left there: as little read as the whole
            if p in self.x.body.blocks and self.x.body.blocks[p].insns:
                y = self.then(y, p, self.x.body.blocks[p].insns[-1].end)
            self._defining = True
            try:
                s = self.val(y)
            finally:
                self._defining = False
            if s is None:
                sb = stack_base(y)
                s = f"&local_{-sb[1]:x}" if sb is not None and sb[2] and sb[1] < 0 else None
            if s is None or len(s) > 110:
                vague = True
                continue
            (later if p is not None and self.flow.dominates(t, p) else first).append(s)
        me = self._mark("v", name)
        first = list(dict.fromkeys(s for s in first if s != me))
        later = list(dict.fromkeys(s for s in later if s != me and s not in first))
        if len(first) + len(later) > 6 and sum(map(len, first + later)) > 660:
            return None  # more than the room six long ones may take: every way is listed, or none
        out = " or ".join(first)
        if later:
            out += (", then each time round " if out else "each time round ") + " or ".join(later)
        if vague:
            out += (" or " if out else "") + "a value this view cannot put in words"
        return out or None

    def name(self, lines: list[str]) -> list[str]:
        """Names what the lines mark and are the first to mention; gives one line for each new value, saying what it is."""
        defs: dict[int, tuple[int, str]] = {}
        todo = [m for ln in lines for m in _MARK.findall(ln)]
        new: set[tuple[str, int]] = set()
        while todo:
            kind, num = todo.pop()
            k = int(num, 16)
            if (kind, k) in new or (kind, k) in self.names:
                continue
            new.add((kind, k))
            if kind == "v":
                d = self.define(self.meets[k]) or "a value this view cannot put in words"
                defs[k] = (int(self.meets[k].rsplit("~", 1)[1], 16), d)
                todo += _MARK.findall(d)
        for kind, rows in (("r", sorted((int(self.meets[k][4:], 16), k) for q, k in new if q == "r")),
                           ("v", sorted((defs[k][0], k) for q, k in new if q == "v"))):
            n = sum(q == kind for q, _ in self.names)
            for i, (a, k) in enumerate(rows):
                self.names[(kind, k)] = f"{kind}{n + i + 1}"
                if kind == "r":
                    self.named_calls[a] = f"r{n + i + 1}"
        return [f"{a:#x}: {self.names[('v', k)]} is {self.fill(d)}" for k, (a, d) in sorted(defs.items(), key=lambda r: (r[1][0], int(self.names[('v', r[0])][1:])))]

    def fill(self, t: str) -> str:
        """A line with the names in it."""
        t = _CALL_MARK.sub(lambda m: f"{self.named_calls[a]} = " if (a := int(m[1], 16)) in self.named_calls else "", t)
        return _MARK.sub(lambda m: self.names.get((m[1], int(m[2], 16)), "?"), t)

    def when(self, conds: list) -> str:
        ts = self.texts(conds)
        return ", only when " + " and ".join(ts[-MAX_WHEN:]) if ts else ""
