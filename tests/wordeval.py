"""Reads the words of a computed contract back as numbers, by the conventions the header of a contract states
(src/maid/words.py): a test can then hold what a line says against what the function does."""

import re

SIZE = {"byte": 8, "word": 16, "dword": 32, "qword": 64}
_TOKEN = re.compile(r"\s*(is one of|is none of|only when|0x[0-9a-f]+|\d+|'(?:\\.|[^'\\])+'|[A-Za-z_.][\w.]*|"
                    r">>u|<<|>>|<=u|>=u|<u|>u|/u|%u|\*u|<=|>=|==|!=|[-+*/%&|^~<>?:(),\[\]!])")
_LEVEL = [["or"], ["and"], ["|"], ["^"], ["&"], ["==", "!=", "<", "<=", ">", ">=", "<u", "<=u", ">u", ">=u", "is one of", "is none of"],
          [">>", "<<", ">>u"], ["+", "-"], ["*", "/", "%", "*u", "/u", "%u"]]


class Open(Exception):
    """A name or a form these words use that no number is known for."""


class V:
    """A value and how many bits it has: 32 or 64, or 0 for a number written out, which is as wide as what it meets."""

    def __init__(self, n: int, w: int, unsigned: bool = False):
        self.n, self.w, self.unsigned = (n & (1 << w) - 1 if w else n), w, unsigned

    def at(self, w: int, unsigned: bool = False) -> int:
        """Its value in w bits, read as signed unless unsigned is asked for."""
        if not self.w or self.w > w:
            n = self.n & (1 << w) - 1
        elif self.w == w or self.unsigned or unsigned:
            n = self.n
        else:
            n = self.n - (self.n >> self.w - 1 << self.w) & (1 << w) - 1
        return n if unsigned else n - (n >> w - 1 << w)


def _c_div(a: int, b: int) -> tuple[int, int]:
    q = abs(a) // abs(b) * (1 if (a < 0) == (b < 0) else -1)
    return q, a - q * b


class Words:
    """names: name -> V. read: (address, bytes) -> number, for `dword[...]`."""

    def __init__(self, text: str, names: dict, read=None):
        self.names, self.read, self.k, self.toks = names, read, 0, []
        at = 0
        while at < len(text.rstrip()):
            m = _TOKEN.match(text, at)
            if m is None:
                raise Open(text[at:])
            self.toks.append(m[1])
            at = m.end()

    def value(self) -> V:
        v = self.tern()
        if self.k != len(self.toks):
            raise Open(" ".join(self.toks[self.k:]))
        return v

    def peek(self, n: int = 0) -> str:
        return self.toks[self.k + n] if self.k + n < len(self.toks) else ""

    def take(self, t: str = "") -> str:
        got = self.peek()
        if not got or t and got != t:
            raise Open(f"{got!r} for {t!r}")
        self.k += 1
        return got

    def tern(self) -> V:
        c = self.binary(0)
        if self.peek() != "?":
            return c
        self.take()
        a = self.tern()
        self.take(":")
        b = self.tern()
        return a if c.n else b

    def binary(self, level: int) -> V:
        if level == len(_LEVEL):
            return self.unary()
        a = self.binary(level + 1)
        while self.peek() in _LEVEL[level]:
            op = self.take()
            if op.startswith("is"):
                among = [self.unary()]
                while self.peek() == ",":
                    self.take()
                    among.append(self.unary())
                w = a.w or 32
                a = V(any(a.at(w) == b.at(w) for b in among) == (op == "is one of"), 32)
                continue
            b = self.binary(level + 1)
            if level == 5 and self.peek() in ("<", "<="):  # 48 <= x <= 57
                c = (self.take(), self.binary(level + 1))
                a = V(self.apply(op, a, b).n and self.apply(c[0], b, c[1]).n, 32)
                continue
            a = self.apply(op, a, b)
        return a

    def apply(self, op: str, a: V, b: V) -> V:
        if op in ("and", "or"):
            return V(a.n != 0 and b.n != 0 if op == "and" else a.n != 0 or b.n != 0, 32)
        u, base = op[-1] == "u", op.rstrip("u")
        w = a.w or 32 if base in (">>", "<<") else max(a.w, b.w) or 32
        x, y = a.at(w, u), b.at(w, u)
        if op == ">>u" and b.n == 64 and isinstance(a, _Product):
            return V(a.whole >> 64, 64)
        if base in ("/", "%"):
            if not y:
                raise Open("a division by 0")
            n = _c_div(x, y)[base == "%"]
        elif op == "*u":
            return _Product(x * y, w)
        else:
            n = {"+": lambda: x + y, "-": lambda: x - y, "*": lambda: x * y, "&": lambda: x & y, "|": lambda: x | y, "^": lambda: x ^ y,
                 ">>": lambda: x >> (y & w - 1), "<<": lambda: x << (y & w - 1), "==": lambda: x == y, "!=": lambda: x != y,
                 "<": lambda: x < y, "<=": lambda: x <= y, ">": lambda: x > y, ">=": lambda: x >= y}[base]()
            if base[0] in "=!<>" and base not in (">>", "<<"):
                w = 32
        return V(int(n), w)

    def unary(self) -> V:
        t = self.take()
        if t in ("-", "~", "!"):
            v = self.unary()
            return V(-v.n if t == "-" else ~v.n if t == "~" else not v.n, v.w)
        if t == "old":
            return self.unary()
        if t == "(":
            cast = (self.take(), self.take())[1] if self.peek() in ("signed", "unsigned") and self.peek(1) in SIZE else self.peek()
            signed = self.toks[self.k - 2] == "signed" and cast in SIZE
            if cast == "unsigned" and self.peek(1) == ")":
                self.k += 2
                v = self.unary()
                return V(v.n, v.w, True)
            if cast in SIZE and self.peek(0 if signed else 1) == ")":
                self.k += 1 if signed else 2
                return self.narrow(self.unary().n, SIZE[cast], signed)
            v = self.tern()
            self.take(")")
            return v
        signed = t == "signed"
        t = self.take() if signed else t
        if t in SIZE and self.peek() == "[":
            self.take()
            a = self.tern()
            self.take("]")
            if self.read is None:
                raise Open("memory")
            return self.narrow(self.read(a.at(64, True), SIZE[t] // 8), SIZE[t], signed)
        if t[0].isdigit():
            return V(int(t, 0), 0)
        if t[0] == "'":
            return V(ord(t[1:-1].encode().decode("unicode_escape")), 0)
        if t not in self.names or self.peek() == "(":
            raise Open(t)
        return self.names[t]

    @staticmethod
    def narrow(n: int, bits: int, signed: bool) -> V:
        n &= (1 << bits) - 1
        return V(n - (n >> bits - 1 << bits) if signed else n, max(bits, 32))


class _Product(V):
    def __init__(self, whole: int, w: int):
        super().__init__(whole, w)
        self.whole = whole


def results(lines: list[str], names: dict, read=None) -> list[tuple[str, V | None]]:
    """The results that a contract's lines allow for one call; None for one these words give no number for."""
    out = []
    for ln in lines:
        m = re.match(r"0x[0-9a-f]+: (?:returns|leaves in eax) (.*?)(?:, only when (.*)| on (?:some|the other) ways)?$", ln)
        if m is None:
            continue
        try:
            if m[2] and not Words(m[2], names, read).value().n:
                continue
        except Open:
            pass
        try:
            out.append((ln, Words(m[1], names, read).value()))
        except Open:
            out.append((ln, None))
    return out
