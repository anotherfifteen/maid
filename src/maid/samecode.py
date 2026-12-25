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
  - a string by its text; other data by its bytes, by all the data, functions and imports its pointers
    lead to, and by which of the function's globals it is (first, second, ...). A table ends where the
    next thing that the file refers to begins.

Where a table ends is a guess in a file without symbols: a reference into its middle looks like the start of
the next one. The digest is made the same way with and without symbols, so that both can be compared, and
compared() also says whether this file's symbols confirm every table (and that a loop's end is not left
out). Only a build that confirms them may name a function; a knowledge base keeps that as `sure`.

Only addresses are left out, because they are layout. What the digest cannot see it says nothing about:
which global variable a function uses (two getters for two counters are the same code), and what a function
pointer holds at run time. A function with bytes that are no instructions, or a branch or a pointer to
code that belongs to no known function, has no digest at all. Neither has anything in an object file: what
it refers to is filled in by the linker.
Any change to a callee changes the digest, so another compiler or version usually gives another digest:
that match stays "similar" and backs a hypothesis, not an identity.
"""

from __future__ import annotations

import bisect
import hashlib
import re
import struct
import threading

from .inventory import function_at, function_starting, inventory

FORM = "same1:"  # raise the number when the digest covers something else: digests of another form never match
MAX_GRAPH = 20_000  # functions one digest may depend on
_HEX = re.compile(r"0x[0-9a-f]+")
_REGS = re.compile(r"\b(?:[xyz]?mm\d+|r[a-ds][xip]|r[sb]p|r\d+[dwb]?|e[a-ds][xip]|e[sb]p|[a-ds][xilhp]l?)\b")
# one float or double, at the end of the name or, for a conversion, before the 2; packed forms (pmaxsd) start with p
_SCALAR = re.compile(r"v?(?:mov|add|sub|mul|div|sqrt|min|max|u?comi|cmp\w*|round|cvtt?|fn?m(?:add|sub)\w*?)(s[sd])(?:2\w+)?$")
# instructions whose immediate can be an address; of the others (imul, and, xor) it is a number
_TAKES_ADDRESS = ("mov", "movabs", "push", "cmp", "add", "sub")
_PTR = {"byte": 1, "word": 2, "dword": 4, "fword": 6, "qword": 8, "tbyte": 10, "xmmword": 16, "ymmword": 32, "zmmword": 64}
_GOT_TABLE = re.compile(r"\[(?!esp|ebp)e\w\w\+e\w\w(?:\*\d)?[+-]")  # [ebx+eax*4-0x1f40]
MAX_CASES = 4096
MAX_SCAN = 1 << 24  # bytes of one section searched for stored addresses
MAX_DATA = 1 << 16  # bytes of data one reference may lead to


def _hash(x) -> str:
    return hashlib.sha256(repr(x).encode("utf-8", "backslashreplace")).hexdigest()


def _indexed(text: str) -> bool:
    """The instruction's memory operand adds a register to its address: it may reach all of an object."""
    at = re.search(r"\[([^\]]*)\]", text)
    return bool(at and re.search(r"(?<![0-9a-z])(?!rip|eip)[a-z]", at[1]))


def _width(ins, a: int) -> int:
    """Bytes of the object at a that the instruction can reach: all of it when it takes the address or
    adds a register to it, else what it reads there (at most: neighbours cost a match, never truth)."""
    m, text = ins.mnemonic, ins.text.split("  ;")[0]
    if m == "lea" or a in ins.imms or _indexed(text) or m.startswith("bt"):
        return MAX_DATA
    said = re.search(r"\b(\w+) (?:ptr|bcst) ", text)
    if said:
        return _PTR.get(said[1], 64)
    scalar = _SCALAR.match(m)
    if scalar:
        return 4 if scalar[1] == "ss" else 8
    regs = _REGS.findall(text)
    return max((_PTR["zmmword"] if x.startswith("z") else _PTR["ymmword"] if x.startswith("y") else
                16 if x.startswith("x") else 8 if x[0] in "rm" and x[-1] not in "dwb" else 4 for x in regs), default=64)


class SameCode:
    """Digests of one binary's functions, computed when asked for and kept."""

    def __init__(self, b):
        self.b = b
        self._lock = threading.RLock()  # workers share this object, and a half-made digest reads as none
        inventory(b)
        # start -> (hash of the code with its functions as "the first, the second", those functions in order,
        # whether all it depends on was compared for sure: _whole)
        self._own: dict[int, tuple[str, tuple[int, ...], bool] | None] = {}
        self._done: dict[int, str | None] = {}
        self._sure: set[int] = set()
        self._webs: dict[tuple[int, int], tuple[str, tuple[int, ...], bool] | None] = {}  # the same for data
        self._texts: dict[int, str | None] = {}
        self._vars = sorted(b.data_symbols)
        self._large: set[int] = set()  # data that leads to more than MAX_DATA bytes
        self._index: dict[int, dict[int, int]] = {}  # function start -> instruction address -> its position
        # an object file does not say yet what it refers to: its fields are filled in by the linker
        self._unlinked = b.file_type in ("ET_REL", "MH_OBJECT", "COFF_OBJ")
        self._lo = min((s.addr for s in b.sections if s.addr), default=0)
        self._hi = max((s.end for s in b.sections), default=0)
        self._imm_is_addr = self._lo >= 0x10000  # in a file that loads anywhere, an immediate is a number
        stored = self._stored() if self._imm_is_addr else ()
        self._referred = sorted({*b.xref_index(), *b.relative_slots.values(), *stored})

    def digest(self, lo: int) -> tuple[str | None, bool]:
        """(the digest of the function that starts at lo, or None when part of its code is not known;
        whether this file's symbols confirm that every table in it was compared to its end)."""
        if self._unlinked:
            return None, False
        with self._lock:
            if lo not in self._done:
                self._solve(lo)
            return self._done.get(lo), lo in self._sure

    def _stored(self) -> set[int]:
        """The addresses stored in the data of a file that loads at one address, which lists no relocations."""
        b, step, lo, hi = self.b, self.b.bitness // 8, self._lo, self._hi
        out: set[int] = set()
        for s in b.sections:
            if s.addr and not s.exec and not s.nobits and s.size <= MAX_SCAN:
                raw = b.read(s.addr, s.size)
                out.update(v for (v,) in struct.iter_unpack("<Q" if step == 8 else "<I", raw[:len(raw) // step * step])
                           if lo <= v < hi)
        return out

    # ------------------------------------------------------------------ one function
    def _place(self, a: int, callees: dict[int, int]):
        """Another function's start, or a place inside one (a .cold part jumps back into its parent)."""
        f = function_at(self.b, a)
        if f is None:
            return None
        fn = ("fn", callees.setdefault(f.lo, len(callees)))
        if a == f.lo:
            return fn
        if f.lo not in self._index:
            self._index[f.lo] = {i.addr: k for k, i in enumerate(i for i in self.b.decode(f.lo, f.hi) if not i.pad)}
        return (fn, "after", self._index[f.lo].get(a, a - f.lo - (1 << 32)))  # or the middle of an instruction

    def _data(self, ins, a: int, index: dict[int, int], order: dict[int, int], callees: dict[int, int]):
        """(what the function refers to at a, without where it is; whether that was all of it), or None."""
        b = self.b
        number = a in ins.imms  # or it may be one
        if function_starting(b, a) is not None:
            return self._place(a, callees), True
        if a in b.got_names:
            return ("slot", b.got_names[a]), True
        sec = b.section_for(a)
        if sec is None:
            return ("abs", a), True
        if sec.exec:
            place = self._place(a, callees)
            return (place, not number) if place is not None else None
        width = _width(ins, a)
        if sec.nobits:
            return ("zero", order.setdefault(a, len(order))), width != MAX_DATA or self._variable(a)
        if width == MAX_DATA:
            text = self._text(a)
            if text is not None:
                return ("str", text), self._whole(a, a + 1 + len(text.encode()), True)
            cases = self._cases(a, index)
            if cases is None:
                return None
            if cases:
                return ("cases", cases), False  # where it ends is a guess
        end = min(a + width, sec.end)
        if (a, end) not in self._webs:
            self._webs[a, end] = self._web(a, end, width == MAX_DATA)
        web = self._webs[a, end]
        if web is None:
            return None
        calls = tuple(callees.setdefault(f, len(callees)) for f in web[1])
        return ("data", order.setdefault(a, len(order)), web[0], calls), web[2]

    def _symbol(self, a: int) -> tuple[int, int] | None:
        """[start, end) of the variable that holds a, by the file's symbols."""
        k = bisect.bisect_right(self._vars, a) - 1
        if k < 0:
            return None
        lo = self._vars[k]
        hi = lo + self.b.data_symbols[lo][1]
        return (lo, hi) if a < hi else None

    def _variable(self, a: int) -> bool:
        return (self._symbol(a) or (None,))[0] == a

    def _whole(self, a: int, stop: int, text: bool = False) -> bool:
        """The object at a ends before stop, so nothing of it was left out: by its symbol, or, for text, because
        it has none (a string literal). A reference into the middle of a table looks like the start of
        the next one, and only the symbols of a build say which it is."""
        at = self._symbol(a)
        if at is None:
            return text
        return at[0] == a and (at[1] <= max(stop, self._next(a)))

    def _web(self, a: int, end: int, whole: bool) -> tuple[str, tuple[int, ...], bool] | None:
        """(a hash of the data from a to end and all data its pointers lead to, numbered as they are met; the
        functions they point to; whether every object in it was whole: the first only when asked). None when
        it is more than MAX_DATA bytes: then nobody compared all of it."""
        b, step = self.b, self.b.bitness // 8
        found, todo, size, web, sure = {a: 0}, [a], 0, [], True
        callees: dict[int, int] = {}
        zeros: dict[int, int] = {}
        for x in todo:
            sec = b.section_for(x)
            stop = end if x == a and not whole else min(end if x == a else x + MAX_DATA, self._next(x), sec.end)
            size += stop - x
            if size >= MAX_DATA or x in self._large:
                self._large.add(a)
                return None
            sure = sure and (x == a and not whole or self._whole(x, stop))
            raw, out = b.read(x, stop - x), []
            for at in range(x, stop, step):
                word = raw[at - x:at - x + step]
                if at in b.got_names:
                    out.append(("slot", b.got_names[at]))
                    continue
                p = self._address(at, word) if at % step == 0 and len(word) == step else None
                to = b.section_for(p) if p is not None else None
                if to is None:
                    out.append(word)
                elif to.exec:
                    place = self._place(p, callees)
                    if place is None:
                        return None  # nowhere known
                    out.append(place)
                elif to.nobits:
                    out.append(("zero", zeros.setdefault(p, len(zeros))))
                    sure = sure and self._variable(p)
                elif (text := self._text(p)) is not None:
                    out.append(("str", text))
                    sure = sure and self._whole(p, p + 1 + len(text.encode()), True)
                else:
                    if p not in found:
                        found[p] = len(found)
                        todo.append(p)
                    out.append(("data", found[p]))
            while whole and len(out) > 1 and isinstance(out[-1], bytes) and not any(out[-1]):
                out.pop()  # zeros at the end may be the padding before the next thing
            web.append(tuple(out))
        return _hash(web), tuple(callees), sure

    def _address(self, a: int, word: bytes) -> int | None:
        """The address stored at a, where the file has these bytes; None when that is a number."""
        p = self.b.relative_slots.get(a)
        if p is None:
            p = int.from_bytes(word, "little")
            if p < 0x10000 or not self._lo <= p < self._hi:
                return None
        return p if self.b.section_for(p) is not None else None

    def _cases(self, a: int, index: dict[int, int]) -> tuple[int, ...] | None:
        """A table of offsets from its own start to instructions of this function: a switch whose size the
        jump-table search could not prove. None when a case leads out of the function, so that where
        the table ends is not known."""
        raw = self.b.read(a, min(self._next(a) - a, 4 * MAX_CASES))
        to = [a + w for (w,) in struct.iter_unpack("<i", raw[:len(raw) // 4 * 4])]
        n = next((k for k, t in enumerate(to) if t not in index), len(to))
        if n < 2:
            return ()
        if n == MAX_CASES or n < len(to) and (sec := self.b.section_for(to[n])) is not None and sec.exec \
                or any(t in index for t in to[n:]):
            return None
        return tuple(index[t] for t in to[:n])

    def _text(self, a: int) -> str | None:
        """The string at a, when nothing but zeros follows it up to the next thing the file refers to: not the
        first of a row of names, nor a table whose first bytes look like text."""
        if a not in self._texts:
            raw = self.b.read(a, 256)
            if 0 not in raw:
                raw = self.b.read(a, MAX_DATA)
            n = raw.find(0)
            s = None
            if n >= 0 and self._address(a, raw[:self.b.bitness // 8]) is None \
                    and all(c >= 0x20 and c != 0x7F or c in b"\a\b\t\n\v\f\r\x1b" for c in raw[:n]) \
                    and not any(self.b.read(a + n, self._next(a) - a - n)):
                try:
                    s = raw[:n].decode("utf-8")
                except UnicodeDecodeError:
                    pass
            self._texts[a] = s
        return self._texts[a]

    def _next(self, a: int) -> int:
        k = bisect.bisect_right(self._referred, a)
        return self._referred[k] if k < len(self._referred) else a + MAX_DATA

    def _code(self, lo: int) -> tuple[str, tuple[int, ...], bool] | None:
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
        callees: dict[int, int] = {}
        out: list = []
        sure = True
        wide, ends = set(), set()  # what it may reach all of; where the variables it uses end
        for i in insns:
            if i.flow == "invalid":
                return None
            if i.flow in ("call", "jump", "cjump"):
                t = i.target
                if t in index:
                    out.append((i.mnemonic, "at", index[t]))
                elif t in plt:
                    out.append((i.mnemonic, "import", plt[t]))
                else:
                    place = self._place(t, callees) if t is not None else None
                    if place is None:
                        return None  # nowhere known
                    out.append((i.mnemonic, i.flow, place))
                continue
            text = i.text.split("  ;")[0]
            t = tables.get(i.addr) if i.flow == "ijump" else None
            if t is not None:
                cases = tuple(index[x] if x in index else self._place(x, callees) for x in t.targets)
                if None in cases:
                    return None  # nowhere known
                out.append(("switch", t.status, t.bias, cases))
                sure = sure and t.status == "resolved"  # else its size is not proven: later cases may differ
                continue
            refs = self._refs(i, text)
            if refs is None:
                return None
            told = []
            for r in refs:
                if r in starts:
                    told.append("table")  # counted at the jump, by its cases
                    continue
                d = self._data(i, r, index, order, callees)
                if d is None:
                    return None
                told.append(d[0])
                sure = sure and d[1]
                if _width(i, r) == MAX_DATA:
                    wide.add(r)
                at = self._symbol(r)
                if at:
                    ends.add(at[1])
            if refs:
                text = _HEX.sub(lambda m: "ADDR" if int(m[0], 16) in refs else m[0], text)
                if b.bitness == 32 and "ADDR" not in text:  # reached from the GOT, whose place is layout
                    text = re.sub(r"[+-]0x[0-9a-f]+\]|[+-]\d+\]", "+ADDR]", text)
            out.append((text, tuple(told)))
        # a loop that ends at the end of a variable takes the address of what follows it: only the distance
        # tells how long the loop is, and it is not in the digest
        self._own[lo] = (_hash(out), tuple(callees), sure and not wide & ends)
        return self._own[lo]

    def _refs(self, ins, text: str) -> list[int] | None:
        """The addresses an instruction refers to; None when it uses one that can't be told."""
        if not self._imm_is_addr:
            refs = [r for r in ins.refs if r not in ins.imms]
            if self.b.bitness == 32 and not refs and _GOT_TABLE.search(text):
                return None  # a table reached from the GOT with a register added
            return refs
        refs = [r for r in ins.refs if r not in ins.imms or ins.mnemonic in _TAKES_ADDRESS]
        at = re.search(r"\[([^\]]*)\]", text)
        for m in _HEX.findall(at[1]) if at else ():
            a = int(m, 16)
            if a not in refs and self._lo <= a < self._hi and self.b.section_for(a) is not None:
                refs.append(a)  # [rbx*4+table]
        return refs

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
            own = self._code(v)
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
        owns = {v: self._code(v) for v in group}
        if any(o is None or any(w not in inside and self._done.get(w) is None for w in o[1]) for o in owns.values()):
            for v in group:
                self._done[v] = None
            return
        if all(sure and all(w in inside or w in self._sure for w in calls) for _, calls, sure in owns.values()):
            self._sure.update(group)
        first = {v: _hash((own, ["group" if w in inside else self._done[w] for w in calls]))
                 for v, (own, calls, _) in owns.items()}
        if len(group) == 1 and group[0] not in owns[group[0]][1]:
            self._done[group[0]] = first[group[0]]
            return
        for _ in range(min(len(group), 8)):  # each round tells members apart by who they call in the group
            first = {v: _hash((first[v], [first[w] for w in owns[v][1] if w in inside])) for v in group}
        whole = _hash(sorted(first.values()))
        for v in group:
            self._done[v] = _hash((first[v], whole))


_MAKE = threading.Lock()


def of(b) -> SameCode:
    """The binary's SameCode, made once."""
    with _MAKE:
        got = getattr(b, "_samecode", None)
        if got is None:
            got = b._samecode = SameCode(b)
    return got


def compared(b, lo: int) -> tuple[str | None, bool]:
    """(digest, whether this file proves that the digest covers all of the function's data)."""
    d, sure = of(b).digest(lo)
    return (FORM + d[:40], sure) if d else (None, False)


def digest(b, lo: int) -> str | None:
    return compared(b, lo)[0]
