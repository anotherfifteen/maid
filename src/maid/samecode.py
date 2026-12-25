"""One digest per function that is equal only when the code is the same: what a knowledge-base match
needs before it may name a function (kb.py).

Two functions that look alike often do different things. Measured on eight C libraries (docs/ACCURACY.md,
"Knowledge-base matches"): with the right function missing from the knowledge base, similarity alone
names a sibling, and the sibling is `set2key` for `set3key`, `encrypt` for `decrypt`, `str_lower` for
`str_upper`. They differ in one constant, one callee or one table, which is what similarity rounds off.

The digest covers, in order, every instruction of the function with what it refers to:

  - registers, immediates and structure offsets as they are,
  - a branch inside the function by the position of the instruction it goes to; a switch by its cases
    (where they could only be guessed, by the guess),
  - an import by name; a direct callee, tail call or function address by that function's own digest,
    so two functions are the same only if everything they call directly or further down is the same,
  - a string by its text; other data by its bytes, by all the data its pointers lead to, and by which of
    the function's globals it is (first, second, ...). A table ends where the next thing that the file
    refers to begins.

Only addresses are left out, because they are layout. What the digest cannot see it says nothing about:
which global variable a function uses (two getters for two counters are the same code), and what a function
pointer holds at run time. A function with bytes that are no instructions, or a branch to nowhere known, has
no digest at all.
Any change to a callee changes the digest, so another compiler or version usually gives another digest:
that match stays "similar" and backs a hypothesis, not an identity.
"""

from __future__ import annotations

import bisect
import hashlib
import re
import struct

from .inventory import function_at, function_starting, inventory

FORM = "same1:"  # raise the number when the digest covers something else: digests of another form never match
MAX_GRAPH = 20_000  # functions one digest may depend on
_HEX = re.compile(r"0x[0-9a-f]+")
_IMPORT = re.compile(r"<([\w.$?@]+?)@(?:plt|got|iat|stub)>")
_WIDE = re.compile(r"\b(?:xmm|ymm|zmm)\d+")
_R64 = re.compile(r"\b(?:r[a-ds][xip]|r[sb]p|r\d+)\b")
_PTR = {"byte": 1, "word": 2, "dword": 4, "qword": 8, "xmmword": 16, "ymmword": 32, "zmmword": 64}
MAX_CASES = 4096
MAX_DATA = 1 << 16  # bytes of data one reference may lead to


def _hash(x) -> str:
    return hashlib.sha256(repr(x).encode("utf-8", "backslashreplace")).hexdigest()


def _width(ins) -> int:
    """Bytes the instruction reads at the address it refers to (at most: a scalar float is told by its name)."""
    m = ins.mnemonic
    if m == "lea" or ins.imms:
        return MAX_DATA if m in ("lea", "mov", "push") else 4
    if m.endswith("ss"):
        return 4
    if m.endswith("sd"):
        return 8
    said = re.search(r"\b(byte|word|dword|qword|xmmword|ymmword|zmmword) ptr ", ins.text)
    if said:
        return _PTR[said[1]]
    if _WIDE.search(ins.text):
        return 16
    return 8 if _R64.search(ins.text.split("  ;")[0]) else 4


class SameCode:
    """Digests of one binary's functions, computed when asked for and kept."""

    def __init__(self, b):
        self.b = b
        inventory(b)
        self._own: dict[int, tuple[list, tuple[int, ...]] | None] = {}  # start -> (tokens, functions referred to)
        self._done: dict[int, str | None] = {}
        self._webs: dict[tuple[int, int], tuple[tuple, list[int]] | None] = {}
        fixed = min((s.addr for s in b.sections if s.addr), default=0) >= 0x10000
        self._referred = sorted({*b.xref_index(), *b.relative_slots.values(), *(self._stored() if fixed else ())})
        self._imm_is_addr = fixed  # in a file that loads anywhere, an immediate is a number, never an address

    def digest(self, lo: int) -> str | None:
        """The digest of the function that starts at lo; None when part of its code is not known."""
        if lo not in self._done:
            self._solve(lo)
        return self._done.get(lo)

    def _stored(self) -> set[int]:
        """The addresses stored in the data of a file that loads at one address, which lists no relocations."""
        b, step = self.b, self.b.bitness // 8
        lo = min(s.addr for s in b.sections if s.addr)
        hi = max(s.end for s in b.sections)
        out = set()
        for s in b.sections:
            if s.addr and not s.exec and not s.nobits:
                raw = b.read(s.addr, s.size)
                out.update(v for (v,) in struct.iter_unpack("<Q" if step == 8 else "<I", raw[:len(raw) // step * step])
                           if lo <= v < hi)
        return out

    # ------------------------------------------------------------------ one function
    def _place(self, a: int, callees: list[int]):
        """Another function's start, or a place inside one (a .cold part jumps back into its parent)."""
        f = function_at(self.b, a)
        if f is None:
            return None
        callees.append(f.lo)
        if a == f.lo:
            return ("fn", a)
        k = sum(1 for i in self.b.decode(f.lo, a) if not i.pad)
        return (("fn", f.lo), "after", k)

    def _data(self, ins, a: int, index: dict[int, int], order: dict[int, int], callees: list[int]):
        """What the function refers to at a, without where it is."""
        b = self.b
        if function_starting(b, a) is not None:
            return self._place(a, callees)
        s = b.string_at(a)
        if s is not None and len(s) >= 4:
            return ("str", s)
        sec = b.section_for(a)
        if sec is None:
            return ("abs", a)
        if sec.exec:
            return self._place(a, callees)
        k = order.setdefault(a, len(order))
        if sec.nobits:
            return ("zero", k)
        if a in b.got_names:
            return ("slot", b.got_names[a])
        width = _width(ins)
        if width == MAX_DATA and self._pointer(a) is None:
            text = self._short(a)
            if text is not None:
                return ("str", text)
            cases = self._cases(a, index)
            if cases:
                return ("cases", cases)
        end = min(a + width, sec.end)
        if (a, end) not in self._webs:
            self._webs[a, end] = self._web(a, end)
        web = self._webs[a, end]
        if web is None:
            return None
        callees.extend(web[1])
        return ("data", k, web[0])

    def _web(self, a: int, end: int) -> tuple[tuple, list[int]] | None:
        """(the data from a to end and all data its pointers lead to, numbered as they are met; the functions
        they point to). None when it is more than MAX_DATA bytes: then nobody compared all of it."""
        b, step = self.b, self.b.bitness // 8
        found, todo, callees, size, web = {a: 0}, [a], [], 0, []
        for x in todo:
            sec = b.section_for(x)
            stop = min(end if x == a else x + MAX_DATA, self._next(x), sec.end)
            size += stop - x
            if size > MAX_DATA:
                return None
            out = []
            for at in range(x, stop, step):
                p = self._pointer(at) if at % step == 0 and stop - at >= step else None
                to = b.section_for(p) if p is not None else None
                text = None if to is None or to.exec or to.nobits else b.string_at(p)
                if to is None:
                    out.append(b.read(at, min(step, stop - at)))
                elif to.exec:
                    out.append(self._place(p, callees) or ("code", None))
                elif to.nobits:
                    out.append(("zero", None))
                elif text and len(text) >= 4 or (text := self._short(p)) is not None:
                    out.append(("str", text))
                else:
                    if p not in found:
                        found[p] = len(found)
                        todo.append(p)
                    out.append(("data", found[p]))
            while len(out) > 1 and isinstance(out[-1], bytes) and not any(out[-1]):
                out.pop()  # zeros at the end may be the padding before the next thing
            web.append(tuple(out))
        return tuple(web), callees

    def _pointer(self, a: int) -> int | None:
        """The address stored at a, when it is one of this file."""
        p = self.b.pointer_at(a)
        ok = p is not None and (a in self.b.relative_slots or p >= 0x10000 and self.b.section_for(p) is not None)
        return p if ok else None

    def _cases(self, a: int, index: dict[int, int]) -> tuple[int, ...]:
        """A table of offsets from its own start to instructions of this function: a switch whose size the
        jump-table search could not prove."""
        out = []
        raw = self.b.read(a, min(self._next(a) - a, 4 * MAX_CASES))
        for (w,) in struct.iter_unpack("<i", raw[:len(raw) // 4 * 4]):
            if a + w not in index:
                break
            out.append(index[a + w])
        return tuple(out) if len(out) > 1 else ()

    def _short(self, a: int) -> str | None:
        """A string too short for the string list ("r", "%d", ""), or None when the bytes are no text."""
        raw = self.b.read(a, 4)
        n = raw.find(0)
        if n > 0 and all(0x20 <= c < 0x7F or c in b"\a\b\t\n\v\f\r\x1b" for c in raw[:n]):
            return raw[:n].decode("ascii")
        if n == 0 and (self.b.string_at(a + 1) or "")[3:]:  # an empty string among the others
            return ""
        return None

    def _next(self, a: int) -> int:
        k = bisect.bisect_right(self._referred, a)
        return self._referred[k] if k < len(self._referred) else a + MAX_DATA

    def _tokens(self, lo: int) -> tuple[list, tuple[int, ...]] | None:
        if lo in self._own:
            return self._own[lo]
        self._own[lo] = None
        f = function_starting(self.b, lo)
        if f is None:
            return None
        b, plt = self.b, self.b.plt_names()
        insns = [i for i in b.decode(f.lo, f.hi) if not i.pad]
        index = {i.addr: k for k, i in enumerate(insns)}
        tables = b.jump_table_details()
        starts = {t.table for a, t in tables.items() if f.lo <= a < f.hi}
        order: dict[int, int] = {}
        callees: list[int] = []
        out: list = []
        for i in insns:
            if i.flow == "invalid":
                return None
            if i.flow in ("call", "jump", "cjump"):
                t = i.target
                if t in index:
                    out.append((i.mnemonic, "at", index[t]))
                elif t in plt or b.reloc_in(i):
                    out.append((i.mnemonic, "import", plt.get(t) or b.reloc_in(i)))
                else:
                    place = self._place(t, callees) if t is not None else None
                    if place is None:
                        return None  # nowhere known
                    out.append((i.mnemonic, i.flow, place))
                continue
            text = i.text.split("  ;")[0]
            imp = _IMPORT.search(i.text)
            if imp:
                out.append((i.mnemonic, i.flow, imp[1], _HEX.sub("N", _IMPORT.sub("", text))))
                continue
            t = tables.get(i.addr) if i.flow == "ijump" else None
            if t is not None:
                cases = tuple(index[x] if x in index else self._place(x, callees) for x in t.targets)
                out.append(("switch", t.status, t.bias, cases))
                continue
            refs = [r for r in i.refs if self._imm_is_addr or r not in i.imms]
            told = []
            for r in refs:
                if r in starts:
                    told.append("table")  # counted at the jump, by its cases
                    continue
                d = self._data(i, r, index, order, callees)
                if d is None:
                    return None
                told.append(d)
            if refs:  # the address in the text, or an i386 displacement from the GOT that leads there
                text = _HEX.sub(lambda m: "ADDR" if int(m[0], 16) in refs or int(m[0], 16) >= 0x100
                                and int(m[0], 16) not in i.imms else m[0], text)
            out.append((text, tuple(told)))
        self._own[lo] = (out, tuple(dict.fromkeys(callees)))
        return self._own[lo]

    # ------------------------------------------------------------------ with everything it calls
    def _solve(self, root: int) -> None:
        """Digests of root and all it refers to, callees first (Tarjan's components, without recursion).
        Functions that call each other get digests from the group as a whole."""
        num: dict[int, int] = {}
        low: dict[int, int] = {}
        stack: list[int] = []
        on: set[int] = set()
        work: list[tuple[int, int]] = [(root, 0)]
        while work:
            v, k = work.pop()
            if k == 0:
                if v in num or v in self._done:
                    continue
                if len(num) >= MAX_GRAPH:
                    for x in stack:
                        self._done[x] = None
                    self._done.setdefault(root, None)
                    return
                num[v] = low[v] = len(num)
                stack.append(v)
                on.add(v)
            own = self._tokens(v)
            kids = own[1] if own else ()
            if k:
                w = kids[k - 1]
                if w in on:
                    low[v] = min(low[v], low[w])
            while k < len(kids):
                w = kids[k]
                k += 1
                if w in self._done:
                    continue
                if w in on:
                    low[v] = min(low[v], num[w])
                elif w not in num:
                    work.append((v, k))
                    work.append((w, 0))
                    break
            else:
                if low[v] == num[v]:
                    group = []
                    while True:
                        w = stack.pop()
                        on.discard(w)
                        group.append(w)
                        if w == v:
                            break
                    self._close(group)

    def _close(self, group: list[int]) -> None:
        inside = set(group)
        owns = {v: self._tokens(v) for v in group}
        if any(o is None or any(w not in inside and self._done.get(w) is None for w in o[1]) for o in owns.values()):
            for v in group:
                self._done[v] = None
            return

        def named(tokens, mark) -> list:
            def one(x):
                if isinstance(x, tuple):
                    return ("fn", mark(x[1])) if len(x) == 2 and x[0] == "fn" else tuple(one(y) for y in x)
                return x
            return [one(t) for t in tokens]

        def outer(w):
            return "group" if w in inside else self._done[w]
        first = {v: _hash(named(owns[v][0], outer)) for v in group}
        if len(group) == 1 and group[0] not in owns[group[0]][1]:
            self._done[group[0]] = first[group[0]]
            return
        for _ in range(min(len(group), 8)):  # each round tells members apart by who they call in the group
            first = {v: _hash((first[v], named(owns[v][0], lambda w: first[w] if w in inside else self._done[w])))
                     for v in group}
        whole = _hash(sorted(first.values()))
        for v in group:
            self._done[v] = _hash((first[v], whole))


def of(b) -> SameCode:
    """The binary's SameCode, made once."""
    with b._inv_lock:
        got = getattr(b, "_samecode", None)
    if got is None:
        got = SameCode(b)
        b._samecode = got
    return got


def digest(b, lo: int) -> str | None:
    d = of(b).digest(lo)
    return FORM + d[:40] if d else None
