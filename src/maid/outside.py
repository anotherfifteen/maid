"""What a user of the program meets, computed from its code: what each option does, what it prints and where,
which exit status follows which problem, the files, variables and input formats it knows.

interface.py lists the options (the getopt string, option-like texts) and says nothing about what they do;
a report written from that names `-v` and leaves its reader to guess (rebuild bench, 2026-12-24). Here the
branch conditions of contracts.py say it: whatever runs only when the option read is 'v' belongs to -v, and
whatever elsewhere runs only when the variable set there is not 0 is what -v changes.

One record, `cli.behaviour`, one fact a line with its address and the function it is in. No model is
involved, and nothing here goes into a model's prompt (spec.py runs it after the analysis).
"""

from __future__ import annotations

import itertools
import re
import time
from dataclasses import dataclass, field, replace

from . import bottomup, interface, libsigs
from . import symex as sx
from .binary import escape
from .contracts import Contract, Fact, Program
from .dataflow import In, Site, Ways, _bare, _rewrap
from .symex import X
from .words import peel

VERSION = "1"
MAX_LINES = 400
PER_OPTION = 8  # things one option does that are listed, and as many places its variables decide in
COMPARE = frozenset("strcmp strcasecmp strcoll __strcmp_sse2".split())
COMPARE_N = frozenset("strncmp strncasecmp".split())
# where printing functions take the stream, the text and a format's first value
BOTH = "stderr or stdout"
PRINTS = {"printf": ("stdout", 0), "__printf_chk": ("stdout", 1), "puts": ("stdout", 0), "_IO_puts": ("stdout", 0), "vprintf": ("stdout", 0),
          "__vprintf_chk": ("stdout", 1), "perror": ("stderr", 0), "warn": ("stderr", 0), "warnx": ("stderr", 0), "vwarn": ("stderr", 0),
          "vwarnx": ("stderr", 0), "err": ("stderr", 1), "errx": ("stderr", 1), "verr": ("stderr", 1), "verrx": ("stderr", 1),
          "error": ("stderr", 2), "fprintf": (0, 1), "__fprintf_chk": (0, 2), "vfprintf": (0, 1), "__vfprintf_chk": (0, 2),
          "fputs": (1, 0), "fputs_unlocked": (1, 0), "fwrite": (3, 0), "fwrite_unlocked": (3, 0), "write": ("fd", 1), "syslog": ("the system log", 1),
          "__syslog_chk": ("the system log", 2), "dprintf": ("fd", 1), "__dprintf_chk": ("fd", 2)}
CHARS = {"putchar": ("stdout", 0), "putc": (1, 0), "fputc": (1, 0), "_IO_putc": (1, 0), "putchar_unlocked": ("stdout", 0), "putc_unlocked": (1, 0)}
ADDS_ERRNO = frozenset(("perror", "warn", "err", "vwarn", "verr"))
OPENS = {"fopen": (0, 1), "fopen64": (0, 1), "freopen": (0, 1), "freopen64": (0, 1), "open": (0, None), "open64": (0, None), "creat": (0, None),
         "opendir": (0, None), "popen": (0, 1), "openat": (1, None), "openat64": (1, None), "unlink": (0, None), "rename": (0, None),
         "remove": (0, None), "mkdir": (0, None), "chdir": (0, None), "stat": (0, None), "stat64": (0, None), "access": (0, None),
         "execv": (0, None), "execvp": (0, None), "system": (0, None), "dlopen": (0, None), "setlocale": (1, None)}
SCANS = {"sscanf": 1, "__isoc99_sscanf": 1, "__isoc23_sscanf": 1, "scanf": 0, "__isoc99_scanf": 0, "__isoc23_scanf": 0, "fscanf": 1,
         "__isoc99_fscanf": 1, "__isoc23_fscanf": 1, "strptime": 1}
SPLITS = {"strtok": 1, "strtok_r": 1, "strsep": 1}
_HELP = re.compile(r"^(?:\s*|\w+:\s+)(-{1,2}[A-Za-z0-9?@#][^\s,|]*(?:(?:\s*[,|/]\s*|\s+or\s+|\s)-{1,2}[A-Za-z0-9?][^\s,|]*)*(?:[ =](?:\[?<?[A-Za-z][\w.:|-]*>?\]?|#))?)"
                   r"(?:\s{2,}|\s*\t\s*|\s+[-:=]+\s+|\s*:\s+|(?<=\w>)\s|(?<= #)\s)(\S.*)$")
# compute only, and change nothing: said where their result is used
PURE = frozenset("""strlen strnlen strchr strrchr strstr strcasestr memchr memcmp bcmp index rindex strspn strcspn strpbrk atoi atol atoll abs labs
strcmp strcasecmp strncmp strncasecmp strcoll isatty __ctype_b_loc __ctype_tolower_loc __ctype_toupper_loc __ctype_get_mb_cur_max tolower toupper
ferror feof fileno __errno_location strerror gettext dcgettext ngettext free __stack_chk_fail""".split())
ALLOCATES = frozenset("malloc calloc realloc reallocarray strdup strndup aligned_alloc".split())
_ENDS = re.compile(r"(__isoc23_)?strto(l|ll|ul|ull|imax|umax|d|f|ld)")  # they leave in their second argument where in the first they stopped
_NAMES = re.compile(r"(?<![\w-])--?[A-Za-z0-9?@#][\w-]*")
# a text that reads as help: it begins a line with "usage" or says "usage:", or a line of it begins with an option and
# goes on, two spaces or more later, to describe it ("memory usage" in a sentence does not make a text one)
_HELPLIKE = re.compile(r"(?im)^\s*usage\b|\busage:|^\s*-{1,2}[A-Za-z0-9?].{0,60}\s{2,}\S")
_TYPED = re.compile(r"[\x08\x0c\r]")  # marks for bold and underlined type in some help texts (tree): no part of a name
_MARKED = re.compile("\x01[rv][0-9a-f]+\x02|\x03[0-9a-f]+\x04")  # what words.py fills in later: v1, or the name of a call's own result


@dataclass
class Row:
    at: int
    func: str
    text: str
    when: str = ""
    rank: int = 1  # the smaller, the more it tells
    how: str = ""  # "with", "not with", "depends on" or "changed by": what an option has to do with it
    through: tuple = ()  # the variables that tell of the option

    def line(self) -> str:
        return f"{self.at:#x}: {self.text}{self.when} [in {self.func}]"


class Low(int):
    """The low byte of a value whose other bytes are not known: `mov al, 1`, and then all of eax is stored."""


@dataclass
class Option:
    names: list[str]
    value: str = ""  # "", "a value" or "an optional value"
    does: list[Row] = field(default_factory=list)
    decides: list[Row] = field(default_factory=list)
    help: list[Row] = field(default_factory=list)
    tests: list[Row] = field(default_factory=list)  # where the code tests for it, for an option nothing else is known of
    sets: dict[tuple, tuple[str, int | None]] = field(default_factory=dict)  # a variable (see _places) -> its name, the value it is given
    listed: bool = False  # getopt is told of it


@dataclass
class Behaviour:
    options: list[Option] = field(default_factory=list)
    help: list[Row] = field(default_factory=list)
    messages: list[Row] = field(default_factory=list)
    prints: list[Row] = field(default_factory=list)
    exits: dict[int, list[Row]] = field(default_factory=dict)  # by status; -1 for one that is computed
    files: list[Row] = field(default_factory=list)
    env: list[Row] = field(default_factory=list)
    inputs: list[Row] = field(default_factory=list)
    names: list[str] = field(default_factory=list)  # what v1, r1 in these lines are
    groups: list[tuple[str, list[str]]] = field(default_factory=list)  # the lines: each option's, the messages, ...
    lines: list[str] = field(default_factory=list)
    start: dict[tuple, int] = field(default_factory=dict)  # a variable kept in a register -> its value before the options are read
    named: list[str] = field(default_factory=list)  # every option the program's help names (see Outside._named)
    bare: list[str] = field(default_factory=list)  # those of them that no line explains


class Outside:
    def __init__(self, b, p: Program, contracts: list[Contract], deadline: float | None = None):
        self.b, self.p = b, p
        self.deadline, self.cut = deadline, False
        self.cs = [c for c in contracts if c.words is not None]
        self.at = {c.lo: c for c in self.cs}
        self.main = bottomup.main_of(b)
        self.out = Behaviour()
        self.argv: dict[int, set[str]] = {}  # function -> registers that hold argv (or a place in it) on entry
        self._kinds: dict[tuple, str | None] = {}  # (function, a value it reads) -> what _loaded says of it
        self._asked: dict[tuple, str | None] = {}  # the same, for one question that is being answered
        self.word: dict[int, set[str]] = {}  # function -> registers that hold one word of the command line
        self._argv()
        self.given: dict[int, dict[str, set]] = {}  # function -> argument register -> what it can point to
        self.gives: dict[int, set] = {}  # function -> what its result can point to
        self._pointers()
        self.printers = self._printers()
        self.statuses: dict[int, set[int | None]] = {}
        self._statuses()
        self.quits = self._quits()

    def late(self) -> bool:
        """Is the time up? What is found by then is kept, and the record says that more was not looked at."""
        self.cut = self.cut or self.deadline is not None and time.monotonic() > self.deadline
        return self.cut

    # ---------------------------------------------------------------- the command line
    def _argv(self) -> None:
        if self.main in self.at:
            self.argv[self.main] = {self.p.regs[1]}
        todo = [self.main] if self.main in self.at else []
        for _ in range(200):
            if not todo:
                return
            lo = todo.pop()
            c = self.at.get(lo)
            if c is None:
                continue
            flow = c.words.flow
            for s, _ in c.words.x.calls:
                g = self.p.own(s.target)
                if g is None or g.lo not in self.at:
                    continue
                for j, v in enumerate(s.args[:min(len(self.p.regs), self.p.nargs.get(g.lo) or 0)]):
                    k = self._word(lo, v, flow)
                    where = self.argv if k == "argv" else self.word if k == "word" else None
                    if where is not None and self.p.regs[j] not in where.setdefault(g.lo, set()):
                        where[g.lo].add(self.p.regs[j])
                        todo.append(g.lo)
                        self._kinds.clear()

    def _word(self, lo: int, v: X, flow) -> str | None:
        """"argv" for a pointer into argv, "word" for one of its strings (or a place in it), "char" for one of their characters."""
        small = v.w <= 8
        v = peel(v) if v.w <= 32 or v.op in ("zext", "sext") else v
        if small or v.w <= 8 or v.op == "s" and v.a[0] in flow.ex.loads and flow.ex.loads[v.a[0]][1] == 1:
            got = {self._loaded(lo, y.a[0], flow) if y.op == "s" and y.a[0] in flow.ex.loads else None
                   for y in map(peel, flow.sources(v) or []) if y.op != "c"}
            return "char" if self._all(got) == "char" else None
        return self._all({("argv" if k[1] in self.argv.get(lo, ()) else "word" if k[1] in self.word.get(lo, ()) else None) if k[0] == "arg" else
                          self._loaded(lo, k[1], flow) if k[0] == "load" else
                          "itself" if k[0] == "const" and self.p.text_at(k[1]) == "" else None for k in flow.roots(v)})  # at = "": no character of any word

    @staticmethod
    def _all(kinds: set) -> str | None:
        """The same whichever way it came; a way that only brings it round again adds nothing."""
        kinds = kinds - {"itself"} or kinds
        return kinds.pop() if len(kinds) == 1 else None

    def _loaded(self, lo: int, n: str, flow) -> str | None:
        """What is read there: see _word. "itself" when that is what is being asked."""
        a, size, _ = flow.ex.loads[n]
        key = (lo, a if "rsp0" in a.syms() else n)  # one place in the frame is read back many times
        if key in self._kinds:
            return self._kinds[key]
        if key in self._asked:
            return self._asked[key]
        first = not self._asked
        self._asked[key] = "itself"
        self._asked[key] = got = self._what(lo, flow, a, size)
        if first:
            self._kinds[key] = got = None if got == "itself" else got
            self._asked = {}
        return got

    def _what(self, lo: int, flow, a: X, size: int) -> str | None:
        if a.op == "c":
            return "word" if self.b.data_symbols.get(a.a[0], ("",))[0].split("@")[0] == "optarg" or \
                self.b.got_names.get(a.a[0], "").split("@")[0] == "optarg" else None
        if sx.sub(a, sx.S("rsp0")).op == "c":  # put aside in the frame: what every write to that place put there
            x = self.at[lo].words.x
            puts = [(d, k, v) for _, _, q, k, v in x.frame if (d := sx.apart(q, a)) is not None and -k < d < size]
            if not puts or any(d or k != size or v is None for d, k, v in puts):
                return None
            others = self._handed(lo, flow, a, size)
            return self._all({self._word(lo, v, flow) for _, _, v in puts} | others) if None not in others else None
        return {"argv": "word" if size == 8 else None, "word": "char" if size == 1 else None}.get(self._word(lo, a, flow))

    def _handed(self, lo: int, flow, a: X, size: int) -> set:
        """What the calls that get the address of a place in the frame may leave there. "itself" for a function that
        only moves on the pointer it finds there (n = number(&p)), None for one that may put anything there."""
        x, out = self.at[lo].words.x, set()
        given = [y for s, _ in x.calls for y in s.args if sx.apart(a, y) is not None]
        for _, _, q, _, v in x.frame:  # its address kept in another place, which only this function may be able to read
            if v is a and any(sx.apart(q, y) is None or sx.apart(q, y) >= 0 for y in given):
                return {None}
        for s, _ in x.calls:
            for k, y in enumerate(s.args):
                if (d := sx.apart(a, y)) is not None and d >= 0:
                    out.add(self._puts(lo, s, k, d, size, flow))
        return out - {""}

    def _puts(self, lo: int, s: Site, k: int, off: int, size: int, flow, depth: int = 0) -> str | None:
        """What a call may leave in a place off bytes above its argument k: see _handed. "" when it leaves it alone."""
        n, g = libsigs.bare(s.name or ""), self.p.own(s.target)
        if g is None:
            if off or n in libsigs.ONLY_READS:
                return ""  # (what a library function fills in is not looked for behind the start of what it gets)
            if n == "strsep" and k == 0:
                return "itself"
            return self._word(lo, s.args[0], flow) if k == 1 and _ENDS.fullmatch(n) else None
        c = self.at.get(g.lo)
        if c is None or k >= len(self.p.regs) or depth > 3:
            return None if c is None and off == 0 or c is not None else ""
        x, fl, reg = c.words.x, c.words.flow, self.p.regs[k]
        here, out = sx.add(sx.S(reg + "0"), sx.C(off, 64)), {""}
        for m in x.mem:
            if not m.write:
                continue
            d = sx.apart(m.addr, here)
            if d is None and ("arg", reg) in fl.roots(m.addr):
                return None  # at a place this view cannot tell
            if d is not None and -m.size < d < size:
                moved = m.value[1] in ("add", "sub", "inc", "dec") if isinstance(m.value, tuple) else m.value is not None and all(
                    r[0] == "load" and fl.ex.loads[r[1]][0] == here for r in fl.roots(m.value))
                if d or m.size != size or not moved:
                    return None
                out.add("itself")
            elif isinstance(m.value, X) and m.value.w == here.w and ("arg", reg) in fl.roots(m.value):
                return None  # it keeps the address
        for t, _ in x.calls:
            for j, y in enumerate(t.args):
                if y.w == here.w and ("arg", reg) in fl.roots(y):
                    d = sx.apart(here, y)
                    out.add(None if d is None else self._puts(g.lo, t, j, d, size, fl, depth + 1) if d >= 0 else "")
        return None if None in out else "itself" if "itself" in out else ""

    def _getopt(self, c: Contract, t: X) -> Site | None:
        """The getopt call t is the result of."""
        rows = c.words.flow.sources(peel(t), 6)
        sites = set()
        for y in rows or []:
            y = peel(y)
            if y.op == "c":
                continue
            s = c.words.sites.get(int(y.a[0][4:], 16)) if y.op == "s" and y.a[0].startswith("ret@") else None
            if s is None or s.name is None or libsigs.bare(s.name) not in interface.GETOPT:
                return None
            sites.add(s.at)
        at = [c.words.sites[a] for a in sorted(sites)]  # a loop that calls getopt before it and at its end has two
        return at[0] if at and all(s.args[2:4] == at[0].args[2:4] for s in at) else None

    def _long(self, s: Site) -> dict[int, tuple[list[str], str]]:
        """What a getopt call returns -> (the option's names, what value it takes)."""
        if s.at in self._longs:
            return self._longs[s.at]
        out: dict[int, tuple[list[str], str]] = {}
        text = self.p.text_at(s.args[2].const) if len(s.args) > 2 else None
        for o in interface.expand_optstring(text or ""):
            out[ord(o[1])] = ([o[:2]], {"<": "a value", "[": "an optional value"}.get(o[3:4], ""))
        table = s.args[3].const if len(s.args) > 3 and libsigs.bare(s.name) != "getopt" else None
        for name, has, flag, val in interface.long_options(self.b, table) if table else []:
            if flag:
                self.flagged.append((name, has, flag, val, table))
                continue
            names, value = out.setdefault(val & 0xFFFFFFFF, ([], ("", "a value", "an optional value")[has]))
            names.append(f"--{name}")
        self._longs[s.at] = out
        return out

    # ---------------------------------------------------------------- one variable, whoever reads it
    def _places(self, c: Contract, a: X, depth: int = 0) -> set[tuple]:
        """What an address is, said the same in every function: (object, offset). An object is the program's
        own data (("mem",), address), a call that allocates, a function's frame, or what a variable points to.
        Empty when it is not known, or could be more than four things."""
        k, terms = sx._lin_parts(a)
        k = sx.signed(k, a.w)
        if not terms:
            return {(("mem",), k)}
        if len(terms) != 1 or next(iter(terms.values())) != 1 or depth > 5:
            return set()
        t = next(iter(terms))
        flow = c.words.flow
        out: set[tuple] = set()
        if t is sx.S("rsp0"):
            out = {(("frame", c.lo), 0)}
        elif t.op == "s":
            n = t.a[0]
            if n.endswith("0") and n[:-1] in self.p.regs:
                out = self.given.get(c.lo, {}).get(n[:-1], set())
            elif n.startswith("ret@"):
                s = c.words.sites.get(int(n[4:], 16))
                g = self.p.own(s.target) if s is not None else None
                if g is not None:
                    out = self.gives.get(g.lo, set())
                elif s is not None and libsigs.bare(s.name or "") in ALLOCATES:
                    out = {(("new", s.at), 0)}
            elif n in flow.meet:
                for y in flow.sources(t, 6) or []:
                    if y is not t and y.op != "c":
                        out |= self._places(c, y, depth + 1)
            elif n in flow.ex.loads and flow.ex.loads[n][0].op == "c":
                out = {(("at", flow.ex.loads[n][0].a[0]), 0)}
        return {(o, q + k) for o, q in out} if len(out) <= 4 else set()

    def _pointers(self) -> None:
        for _ in range(5):
            ch = False
            for c in self.cs:
                got = self.gives.setdefault(c.lo, set())
                for f in c.facts:
                    if f.kind == "return" and f.value is not None and f.value.op != "c":
                        new = self._places(c, f.value) - got
                        got |= new
                        ch |= bool(new)
                for s, _ in c.words.x.calls:
                    g = self.p.own(s.target)
                    if g is None or g.lo not in self.at:
                        continue
                    for j, v in enumerate(s.args[:min(len(self.p.regs), self.p.nargs.get(g.lo) or 0)]):
                        to = self.given.setdefault(g.lo, {}).setdefault(self.p.regs[j], set())
                        new = {q for q in self._places(c, v) if q[0][0] != "mem" or self.b.section_for(q[1]) is not None} - to
                        to |= new
                        ch |= bool(new)
            if not ch:
                return

    def _called(self, place: tuple) -> str:
        o, k = place
        if o[0] == "mem":
            return self.cs[0].words.place(k)
        what = {"new": lambda: f"what the call at {o[1]:#x} allocates", "at": lambda: f"what {self.cs[0].words.place(o[1])} points to",
                "frame": lambda: f"a local variable of {self.at[o[1]].name}"}[o[0]]()
        return what if o[0] == "frame" else f"the field +{k:#x} of {what}"

    def _first(self, place: tuple, size: int) -> int | None:
        """What a variable of the program holds before anything runs (one in a register: before the options are read)."""
        if place in self.out.start:
            return self.out.start[place]
        if place[0][0] != "mem":
            return None
        sec = self.b.section_for(place[1])
        if sec is None or place[1] in self.b.got_names:  # (optind: the library's own, copied in before main)
            return None
        return 0 if sec.nobits else int.from_bytes(self.b.read(place[1], size), "little")

    def _left(self, c: Contract, place: tuple, f: Fact) -> int | None:
        """What a variable holds once a write to it has run one time, None when that is not known."""
        old = self._first(place, 8)
        if f.value is not None:
            w, v = f.value.w, f.value.const
            if v is None and old is not None:  # x = x * 3
                mine = {*self._reads(c, {place})}
                mine |= {n for n in f.value.syms() if self._starts(c, n, mine)}
                v = sx.subst(f.value, {k: sx.C(old, k.w) for k in sx._walk(f.value) if k.op == "s" and k.a[0] in mine}).const
        elif f.step is not None and old is not None:
            mn, by = f.step[0], f.step[1].const
            w = f.step[1].w
            v = None if by is None else {"add": old + by, "inc": old + 1, "sub": old - by, "dec": old - 1,
                                         "or": old | by, "and": old & by, "xor": old ^ by}[mn]
        else:
            return None
        if v is None:
            return None
        v, w = v & sx.mask(w), max(w, 8)  # (!x is one bit, and a whole byte is written)
        return v | (old & ~sx.mask(w) if old is not None else 0)

    def _starts(self, c: Contract, n: str, mine: set[str]) -> bool:
        """Is n a value a loop carries that is one of mine when the loop is entered? (a variable kept in a register)"""
        flow = c.words.flow
        top = int(n.rsplit("~", 1)[1], 16) if n in flow.meet else None
        if top not in c.words.x.body.loop:
            return False
        loop = flow._after(top, top, True)
        ys = [peel(flow.tidy(y)) for p, y in flow.meet[n] if p not in loop]
        return bool(ys) and all(y.op == "s" and y.a[0] in mine for y in ys)

    # ---------------------------------------------------------------- which option a condition names
    def _chosen(self, c: Contract, cond, before: list) -> list[tuple[tuple[str, ...], str]] | None:
        """The options one branch condition says were given: [(names, value taken)]."""
        w = c.words
        if isinstance(cond, Ways):
            out: list = []
            for way in cond.ways:
                got = [k for i, (q, _) in enumerate(way) if (k := self._chosen(c, q, before + way[:i]))]
                if not got:
                    return None
                out += [k for k in got[-1] if k not in out]
            return out
        pin = w._pin(cond)
        if pin is None:
            return self._helped(c, cond, before)
        t, vs = pin
        s = self._getopt(c, t)
        rows = [w.solved(t, v) for v in vs]
        if s is None and rows:
            s = self._getopt(c, rows[0][0])
        if s is not None:
            opts = self._long(s)
            out = []
            for _, v in rows:
                names, value = opts.get(v & 0xFFFFFFFF, ([], ""))
                if names:
                    out.append((tuple(names), value))
                elif v & 0xFFFFFFFF in (ord("?"), ord(":")):
                    out.append((("an unknown option or a missing value",), ""))
            return out or None
        y = peel(rows[0][0])
        if (got := self._compared(c, y)) is not None and [v for _, v in rows] == [0]:
            return self._worded(c, *got, before)
        if self._word(c.lo, rows[0][0], w.flow) == "char" and (first := self._before(c, rows[0][0], before)):
            return [((f"{first}{chr(v & 0xFF)}" + ("..." if first == "--" else ""),), "") for _, v in rows
                    if chr(v & 0xFF).isascii() and (chr(v & 0xFF).isalnum() or v & 0xFF in b"?@#")] or None
        if (c.lo, y) in self.letters:
            return [((self.letters[(c.lo, y)][v],), "") for _, v in rows if v in self.letters[(c.lo, y)]] or None
        return None

    def _compared(self, c: Contract, y: X) -> tuple[X, str, int | None] | None:
        """(the text compared, what with, how many characters of it at most) when y is the result of a strcmp or strncmp."""
        s = c.words.sites.get(int(y.a[0][4:], 16)) if y.op == "s" and y.a[0].startswith("ret@") else None
        n = libsigs.bare(s.name or "") if s is not None and self.p.own(s.target) is None else ""
        if n not in COMPARE and n not in COMPARE_N or len(s.args) < 3:
            return None
        for a, other in (s.args[:2], s.args[1::-1]):
            text = self.p.text_at(a.const)
            if text:
                return other, text, s.args[2].const if n in COMPARE_N else None
        return None

    def _helped(self, c: Contract, cond, before: list) -> list[tuple[tuple[str, ...], str]] | None:
        """The option a function of the program was asked about, when it answered: arg = value_of(argv, i, "--sort").
        Whatever it returns but 0, it returns only where a word of the command line began with that text."""
        if not (isinstance(cond, X) and cond.op == "lnot" and cond.a[0].op == "eq"):
            return None
        q = c.words._pin(cond.a[0])
        y = peel(q[0]) if q is not None and q[1] == [0] else None
        s = c.words.sites.get(int(y.a[0][4:], 16)) if y is not None and y.op == "s" and y.a[0].startswith("ret@") else None
        g = self.p.own(s.target) if s is not None else None
        g = self.at.get(g.lo) if g is not None else None
        for k, a in enumerate(s.args) if g is not None else ():
            text = self.p.text_at(a.const) if a.op == "c" else None
            if text and interface.OPTION_RE.match(text) and (asked := self._asks(g, k)) is not None and (
                    self._word(g.lo, asked[0], g.words.flow) == "word" or any(n.rstrip("=") == text.rstrip("=") for o in self.out.options for n in o.names)):
                return self._worded(g, asked[0], text, len(text) if asked[1] else None, [])
        return None

    def _asks(self, g: Contract, k: int) -> tuple[X, bool] | None:
        """What g compares with the text of its argument k, when it returns something other than 0 only if they are equal,
        and whether it compares only as many characters as that text has."""
        def called(y: X | None) -> tuple[Site | None, str]:
            s = g.words.sites.get(int(y.a[0][4:], 16)) if y is not None and y.op == "s" and y.a[0].startswith("ret@") else None
            return s, libsigs.bare(s.name or "") if s is not None and self.p.own(s.target) is None else ""

        out: set[X] = set()
        starts = False
        text = sx.S(self.p.regs[k] + "0") if k < len(self.p.regs) else None
        for f in g.facts:
            if f.kind != "return" or f.value is not None and f.value.const == 0:
                continue
            got = None
            same = peel(f.value) if f.value is not None else None  # return !strcmp(...)
            for q in [q for q, _ in f.conds] + ([same] if same is not None and same.op == "eq" else []):
                pin = g.words._pin(q) if not isinstance(q, Ways) else None
                y = peel(pin[0]) if pin is not None and pin[1] == [0] else None
                s, n = called(y)
                if n not in COMPARE | COMPARE_N or len(s.args) < 3:
                    continue
                for a, o in (s.args[:2], s.args[1::-1]):
                    if a == text and (n in COMPARE or (m := called(peel(s.args[2])))[1] == "strlen" and m[0].args[0] == text):
                        got, starts = o, starts or n in COMPARE_N
            if got is None:
                return None
            out.add(got)
        return (out.pop(), starts) if len(out) == 1 else None

    def _worded(self, c: Contract, v: X, text: str, n: int | None, before: list) -> list[tuple[tuple[str, ...], str]] | None:
        """The option (or the word: tool add ...) a comparison of one word of the command line looks for."""
        flow, word = c.words.flow, self._word(c.lo, v, c.words.flow) == "word"
        if not word and any(k[0] in ("stack", "const", "call") for k in flow.roots(v)):
            return None  # a line of a file, say
        first = self._before(c, v, before, text=True) if word else ""
        if first is None:
            return None  # the end of a word whose beginning is not known
        full, part = first + text, n is not None and n <= len(text)  # n characters are compared: any word that starts so
        full = full[:len(first) + n] if part else full
        part &= not full.endswith("=") and not any(full in o.names for o in self.out.options)
        if interface.OPTION_RE.match(full) or part and full.startswith("-") and full.strip("-"):
            return [((full + "..." * part,), "a value" if full.endswith("=") else "")]
        if word and not first and re.fullmatch(r"[A-Za-z][\w-]*", full):
            return [((f'the word "{full}{"..." * part}"',), "")]
        return None

    @staticmethod
    def _spot(flow, a: X) -> tuple[str, int]:
        """An address as (what it counts from, how far): the same for a pointer that is read again."""
        def same(x: X, depth: int = 0) -> X:  # what is read from memory, by where it is read
            x = flow.tidy(x)
            reads = [y for y in sx._walk(x) if y.op == "s" and y.a[0] in flow.ex.loads] if depth < 6 else []
            return sx.subst(x, {y: X("s", (f"[{sx.show(same(flow.ex.loads[y.a[0]][0], depth + 1))}]",), y.w) for y in reads}) if reads else x

        k, terms = sx._lin_parts(same(a))
        return re.sub(r"@0x[0-9a-f]+", "", " ".join(sorted(f"{sx.show(t)}*{m}" for t, m in terms.items()))), sx.signed(k, a.w)

    def _before(self, c: Contract, v: X, before: list, text: bool = False) -> str | None:
        """What stands before a character of a word (or before a place in it, text), as the conditions on the way
        found it: "-" for the letter of -v, "--" for that of --verbose. None when that is not known, or no option."""
        flow, w = c.words.flow, c.words
        known: dict[str, dict[int, str]] = {}

        def learn(q) -> None:
            if isinstance(q, Ways):
                return
            pin = w._pin(q)
            if pin is None:
                return
            t = peel(pin[0])
            if (got := self._compared(c, t)) is not None and pin[1] == [0]:
                at, k = self._spot(flow, got[0])
                known.setdefault(at, {}).update({k + i: ch for i, ch in enumerate(got[1][:got[2]])})
            elif t.op == "s" and t.a[0] in flow.ex.loads and len(pin[1]) == 1 and self._word(c.lo, pin[0], flow) == "char":
                at, k = self._spot(flow, flow.ex.loads[t.a[0]][0])
                known.setdefault(at, {})[k] = chr(pin[1][0] & 0xFF)

        def dash(q) -> bool:
            if isinstance(q, Ways):
                return all(any(dash(k) for k, _ in way) for way in q.ways)
            pin = w._pin(q)
            return bool(pin) and {k & 0xFF for k in pin[1]} == {ord("-")} and self._word(c.lo, pin[0], flow) == "char"

        for q, _ in before:
            learn(q)
        t = v if text else peel(v)
        a = v if text else flow.ex.loads[t.a[0]][0] if t.op == "s" and t.a[0] in flow.ex.loads else None
        at, k = self._spot(flow, a) if a is not None else ("", 0)
        if at in known and any(i < k for i in known[at]):
            lo = min(known[at])
            got = "".join(known[at].get(i, "\0") for i in range(lo, k))
            return got if got.startswith("-") and "\0" not in got else None
        if text:
            return "" if k == 0 or not known and self._word(c.lo, a, flow) == "word" and k == 0 else None
        # a pointer that moves along the word: one dash was seen, and not two
        if a is not None and at in known or any(known[j].get(i) == known[j].get(i + 1) == "-" for j in known for i in known[j]):
            return None
        return "-" if any(dash(q) for q, _ in before) else None

    def _letters(self) -> dict[tuple[int, X], dict[int, str]]:
        """Values a function compares with the letters of options the help text lists, however it got them
        (an option parser of its own): (function, value) -> letter -> option."""
        known = {ord(n[1]): n for o in self.out.options for n in o.names if len(n) == 2}
        out = {}
        for c in self.cs:
            got: dict[X, set[int]] = {}
            for q, _ in c.words.flow.edge.values():
                pin = c.words._pin(q)
                if pin and isinstance(q, In) and len(pin[1]) > 12:
                    continue  # the letters a switch has no case for
                for v in pin[1] if pin else []:
                    t, k = c.words.solved(pin[0], v)
                    got.setdefault(peel(t), set()).add(k)
            for t, vs in got.items():
                letters = {v for v in vs if v < 0x7F and chr(v).isalnum()}
                if len(letters & known.keys()) < 3:
                    continue
                if len(letters & known.keys()) >= 0.8 * len(letters):
                    out[(c.lo, t)] = {v: known[v] for v in letters if v in known}
                elif len(letters & known.keys()) >= 0.5 * len(letters) and self._word(c.lo, sx.trunc(t, 8), c.words.flow) == "char":
                    out[(c.lo, t)] = {v: known.get(v, "-" + chr(v)) for v in letters}  # the help text leaves some out
        return out

    def options(self) -> None:
        self._longs: dict[int, dict] = {}
        self.flagged: list = []
        self.wide: dict[tuple, int] = {}  # a variable -> how many bytes are written to it
        self._kept: list = []  # conditions that memo knows by their id
        self.web: dict[tuple, set[str]] = {}  # a variable kept in a register -> its names in the loop over the options
        self.letters = self._letters()
        found: dict[tuple[str, ...], Option] = {}
        for c in self.cs:  # every option getopt is told of, also those nothing below finds a use for
            for s, _ in c.words.x.calls:
                if s.name and libsigs.bare(s.name) in interface.GETOPT:
                    for names, value in self._long(s).values():
                        found.setdefault(tuple(names), Option(list(names), value, listed=True))
        for name, has, flag, val, table in self.flagged:
            o = found.setdefault((f"--{name}",), Option([f"--{name}"], ("", "a value", "an optional value")[has]))
            o.sets[(("mem",), flag)] = self.cs[0].words.place(flag), val
            o.does.append(Row(table, "the option table", f"writes {self.cs[0].words.place(flag)} = {val}"))
        for c in self.cs:
            if self.late():
                break
            memo: dict[tuple, tuple[int, list, str] | None] = {}
            for g in c.facts:
                if self._noise(g):
                    continue
                each = self._apart(c, g)
                for f in each if any(self._option_of(c, f.conds, memo) for f in each) else [g]:
                    asks = self._asked_by(c, f.conds, memo)
                    if not asks:
                        continue
                    places = self._places(c, f.addr) if f.kind == "write" and f.addr is not None else set()
                    for names, (value, word, rests) in asks.items():
                        rest = min((r for r, _ in rests), key=len)
                        row = Row(f.at, c.name, *self._say(c, f, [(Ways([r for r, _ in rests]), f.at)] if rest and len(rests) > 1 else rest), rank=self._rank(f))
                        row.text = word + row.text
                        o = found.setdefault(names, Option(list(names), value))
                        o.does.append(row)
                        for q in places if len(places) == 1 else ():
                            v = self._left(c, q, f) if any(alone for _, alone in rests) else None
                            self.wide[q] = max(self.wide.get(q, 0), (f.value if f.value is not None else f.step[1]).w // 8 if f.value is not None or f.step else 0)
                            again = q in o.sets and (o.sets[q][1] != v or f.value is None or f.value.const is None)
                            o.sets[q] = self._called(q), None if again else v  # two writes: either may be last, or both count
            self._flags(c, found, memo)
            self._tested(c, found)
        self.out.options = self._joined([*found.values(), *self.out.options])
        self._decided(self.out.options)

    def _tested(self, c: Contract, found: dict[tuple[str, ...], Option]) -> None:
        """A test for an option is an option, whatever hangs on it."""
        flow = c.words.flow
        if c.lo not in self.argv and c.lo not in self.word:
            return
        for (a, _), (q, at) in sorted(flow.edge.items()):
            got = self._chosen(c, q, flow.needed(a)) or ()
            for names, value in got if len(got) < 3 else ():  # many letters that go one way: the way for one that is no option
                if names[0].startswith("-"):
                    o = found.setdefault(names, Option(list(names), value))
                    if all(r.at != at for r in o.tests):
                        o.tests.append(Row(at, c.name, ""))

    def _about(self, c: Contract, q) -> tuple[str, bool]:
        """(which word of the command line a condition looks at, whether it only says that the word ends there)"""
        flow = c.words.flow
        pin = None if isinstance(q, Ways) else c.words._pin(q)
        t = peel(pin[0]) if pin is not None else None
        if t is None:
            return "", False
        if (got := self._compared(c, t)) is not None:
            return self._spot(flow, got[0])[0], False
        if t.op == "s" and t.a[0] in flow.ex.loads and self._word(c.lo, pin[0], flow) == "char":
            return self._spot(flow, flow.ex.loads[t.a[0]][0])[0], pin[1] == [0]
        return "", False

    def _alone(self, c: Contract, conds: list, i: int) -> bool:
        """Is the option that condition i names enough to get here? What follows may only be the end of its word (-n typed
        as it is), and no other option was chosen before it (a compiler writes the loop out for the option after -l)."""
        mine = {n for names, _ in self._chosen(c, conds[i][0], conds[:i]) or () for n in names}
        for k in range(i):
            if (got := self._chosen(c, conds[k][0], conds[:k])) and not any(n.startswith("the word") or any(m.startswith(n) for m in mine) for names, _ in got for n in names):
                return False
        rest = [self._about(c, q) for q, _ in conds[i + 1:]]
        return not rest or all(ends for _, ends in rest) and {at for at, _ in rest} <= {self._about(c, q)[0] for q, _ in conds[:i + 1]}

    def _ways(self, c: Contract, conds: list, most: int = 32) -> list[list]:
        """The same conditions, with each way of its own that a join says an option was chosen by."""
        for i in range(len(conds) - 1, -1, -1):
            q = conds[i][0]
            if (got := self._chosen(c, q, conds[:i])) is None:
                continue
            if not isinstance(q, Ways) or not got or len(q.ways) > most:
                break
            out = [x for way in q.ways for x in self._ways(c, [*conds[:i], *way, *conds[i + 1:]], most // len(q.ways))]
            self._kept.append(out)
            return out
        return [conds]

    def _asked_by(self, c: Contract, conds: list, memo: dict) -> dict[tuple[str, ...], tuple[str, str, list[tuple[list, bool]]]]:
        """The options in whose branch something runs under these conditions -> (value, what stands before the line, and what
        else each way from there to it asks for, with whether that is nothing). One option may lead there by several ways,
        and two options by one each."""
        out: dict = {}
        if self._option_of(c, conds, memo) is not None:
            for way in self._ways(c, conds):
                if (got := self._option_of(c, way, memo)) is not None:
                    i, keys, word = got
                    for names, value in keys:
                        out.setdefault(names, (value, word, []))[2].append((way[i + 1:], self._alone(c, way, i)))
        return out

    def _option_of(self, c: Contract, conds: list, memo: dict) -> tuple[int, list, str] | None:
        """(where in its conditions, the options, what stands before the line) for what runs in an option's branch."""
        k = tuple((id(q), at) for q, at in conds)  # a result has the conditions of its own way, not its block's
        if k not in memo:
            all_ = [(i, got) for i in range(len(conds) - 1, -1, -1) if (got := self._chosen(c, conds[i][0], conds[:i]))]
            dashed = [r for r in all_ if not r[1][0][0][0].startswith("the word")]
            word = ""
            if dashed and dashed[0] is not all_[0]:  # -r none: a word that is an option's value
                word = "for " + " or ".join(n[0].removeprefix("the word ") for n, _ in all_[0][1]) + ": "
            memo[k] = (all_[0][0], (dashed or all_)[0][1], word) if all_ else None
        return memo[k]

    def _apart(self, c: Contract, f: Fact) -> list[Fact]:
        """One write that several branches end in, each with a value of its own: one fact for each."""
        flow, w = c.words.flow, c.words
        v = f.value if f.value is not None else f.step[1] if f.step is not None else None
        if f.kind != "write" or f.way or f.addr is None or f.addr.op != "c" or not isinstance(v, X) or not any(n in flow.meet for n in v.syms()):
            return []
        out, says = [], f.text.split(" = ")[0] + " =" if f.step is None else " ".join(f.text.split()[:3])
        for y, path in flow.expand(v, (f.block, f.at), 64) or []:
            if path:
                conds = flow.along(path, (f.block, f.at))
                self._kept.append(conds)
                new = {"value": y} if f.step is None else {"step": (f.step[0], y)}
                out.append(replace(f, conds=conds, text=f"{says} {w.vague(y)}", **new))
        return out

    def _flags(self, c: Contract, found: dict[tuple[str, ...], Option], memo: dict) -> None:
        """Variables of the function that reads the options which never leave a register: one value before the loop
        over the options, and in it nothing but what the branch of an option gives them."""
        flow, blocks = c.words.flow, c.words.x.body.blocks
        for n, rows in flow.meet.items():
            top = int(n.rsplit("~", 1)[1], 16)
            if top not in c.words.x.body.loop:
                continue
            loop = flow._after(top, top, True)
            before = [flow.tidy(y) for p, y in rows if p not in loop]
            first, known = {y.const for y in before}, lambda y: y.const
            if None in first:  # its low byte may be known, and be all that is ever looked at
                first, known = {sx.trunc(y, 8).const for y in before}, lambda y: None if (k := sx.trunc(y, 8).const) is None else Low(k)
            if len(first) != 1 or None in first:
                continue
            sets: dict[tuple[str, ...], tuple[str, set[int | None]]] = {}
            start = known(before[0])
            # web: the names it has where ways join outside the options' branches; seen: those and the joins inside a branch
            todo, web, seen, sure = [(p, top, y) for p, y in rows if p in loop], {n}, {n}, True
            while todo and sure:
                p, at, y = todo.pop()
                y = flow.tidy(y)
                base, wrap = _bare(y)
                edge = [flow.edge[(p, at)]] if (p, at) in flow.edge else []
                conds = flow.needed(p) + edge
                self._kept.append(conds)
                asked = self._asked_by(c, conds, memo)
                other = False
                if base.op == "s" and base.a[0] in flow.meet:
                    m = base.a[0]
                    if m in seen:
                        continue  # as it was
                    at = int(m.rsplit("~", 1)[1], 16)
                    inside = flow.needed(at) if at in blocks and at in loop else []
                    self._kept.append(inside)
                    if at != top and at in blocks and at in loop and (not asked or self._asked_by(c, inside, memo)):
                        seen.add(m)
                        if not asked:
                            web.add(m)
                        todo += [(q, at, _rewrap(z, wrap)) for q, z in flow.meet[m]]
                        continue
                    other = True  # (v = w in an option's branch)
                here = p, blocks[p].insns[-1].addr
                rows_ = [(y, None)]
                if base.op != "s" and any(k in flow.meet and k not in seen for k in y.syms()):  # one option's branch runs on into another's
                    rows_ = flow.expand(y, here, 16) or rows_
                for y, path in rows_:
                    conds = (flow.along(path, here) if path else flow.needed(p)) + edge
                    self._kept.append(conds)
                    got = self._asked_by(c, conds, memo)
                    now = known(self._put(y, dict.fromkeys(web, start)))
                    for names, (value, _, rests) in got.items():
                        sets.setdefault(names, (value, set()))[1].add(now if any(alone for _, alone in rests) else None)
                    # (what is read back from the frame may be the variable's own value, put aside)
                    sure = sure and (known(y) == start or bool(got) and all(k in seen or other or k not in flow.meet and not (
                        k in flow.ex.loads and "rsp0" in flow.ex.loads[k][0].syms()) for k in y.syms()))
            if not sure:
                continue
            place = ("reg", c.lo), n
            self.out.start[place] = start
            self.web[place] = web
            for names, (value, vs) in sets.items():
                o = found.setdefault(names, Option(list(names), value))
                o.sets[place] = "a local variable", next(iter(vs)) if len(vs) == 1 else None

    @staticmethod
    def _joined(opts: list[Option]) -> list[Option]:
        """-v of the code and "-v, --verbose" of the help text are one option."""
        out: list[Option] = []
        for o in opts:
            same = [q for q in out if {n.rstrip("=") for n in q.names} & {n.rstrip("=") for n in o.names}]
            if not same:
                out.append(o)
                continue
            if sum(q.listed for q in same) > 1:  # getopt tells these apart, whatever a line of the help text names
                same = [max(same, key=lambda q: sum(3 - min(n.count("-"), 2) for n in q.names if n in o.names))]
            q = same[0]
            for r in same[1:]:
                out.remove(r)
            taken = {n for r in out if r is not q and r.listed for n in r.names}
            for r in (*same[1:], o):
                q.names += [n for n in r.names if n not in q.names and n.rstrip("=") not in q.names and n not in taken]
                q.listed |= r.listed
                q.value = q.value or r.value
                q.does += [d for d in r.does if d not in q.does]
                q.help += [d for d in r.help if d not in q.help]
                q.tests += [d for d in r.tests if d not in q.tests]
                q.sets.update(r.sets)
        return out

    def _noise(self, f: Fact) -> bool:
        if any(isinstance(q, X) and q.const == 0 for q, _ in f.conds):
            return True  # it never runs
        return f.site is not None and f.site.name is not None and (
            self.p.own(f.site.target) is None and libsigs.bare(f.site.name) in PURE or libsigs.bare(f.site.name) in interface.GETOPT)

    def _rank(self, f: Fact) -> int:
        n = libsigs.bare(f.site.name or "") if f.site is not None else ""
        return 0 if f.kind == "write" or n in PRINTS or n in interface.EXITS or n in OPENS else 1

    def _say(self, c: Contract, f: Fact, conds: list) -> tuple[str, str]:
        w = c.words
        t, when = f.text, w.when(conds)
        self.out.names += [f"{ln} [in {c.name}]" for ln in w.name([t, when])]
        return w.fill(t), w.fill(when)

    def _holds(self, q, m: dict[str, int]) -> bool | None:
        """Is a branch condition true, false or neither once the values read under these names are known?"""
        if isinstance(q, Ways):
            ways = [[self._holds(k, m) for k, _ in w] for w in q.ways]
            return True if any(all(k is True for k in w) for w in ways) else False if all(False in w for w in ways) else None
        x = q.value if isinstance(q, In) else q
        v = self._put(x, m).const
        return None if v is None else q.holds(v) if isinstance(q, In) else bool(v)

    def _picks(self, c: Contract, f: Fact, args: list[X]) -> dict[int, list[tuple[int, list]]]:
        """The arguments of a call that ways which join before it make one of a few constants: puts(x ? "yes" : "no")
        -> which argument -> each constant and the conditions on the way to it."""
        flow, out = c.words.flow, {}
        for j, v in enumerate(args):
            if v.op == "s" and v.a[0] in flow.meet or any(n in flow.meet for n in v.syms()) and v.op == "zext":
                got = flow.expand(v, (f.block, f.at), 16) or []
                if 1 < len(got) and all(y.op == "c" and path is not None for y, path in got) and len({y.const for y, _ in got}) > 1:
                    out[j] = [(y.const, flow.along(path, (f.block, f.at))) for y, path in got]
        return out

    def _told(self, c: Contract, f: Fact, args: list[X], picks: dict, given: dict[str, int], first: dict[str, int]) -> tuple[list[str], bool]:
        """The arguments of a call that an option makes another constant, and whether the call is sure to run with each
        of the two as far as its own conditions go (else it only depends on the option)."""
        known = {id(q) for q, _ in f.conds}

        def now(j: int, v: X, m: dict[str, int]) -> tuple[int | None, bool]:
            if j not in picks:
                return self._put(v, m).const, True
            left = [(k, all(id(q) in known or self._holds(q, m) for q, _ in conds)) for k, conds in picks[j]
                    if all(self._holds(q, m) is not False for q, _ in conds)]
            return (left[0][0], any(sure for _, sure in left)) if len({k for k, _ in left}) == 1 else (None, False)

        rows = [(j, v.w, *now(j, v, given), *now(j, v, first)) for j, v in enumerate(args)]
        rows = [r for r in rows if r[2] is not None and r[4] is not None and r[2] != r[4]]
        return ([f"{c.words.const(x, w)} as argument {j + 1}, not {c.words.const(y, w)}" for j, w, x, _, y, _ in rows],
                all(s and u for _, _, _, s, _, u in rows))

    @staticmethod
    def _put(v: X, m: dict[str, int]) -> X:
        def value(k: X) -> X:
            n = m[k.a[0]]
            return sx.bitop("or", sx.bitop("and", k, sx.C(-0x100, k.w)), sx.C(n, k.w)) if isinstance(n, Low) and k.w > 8 else sx.C(n, k.w)

        return sx.subst(v, {k: value(k) for k in sx._walk(v) if k.op == "s" and k.a[0] in m})

    def _open(self, q, m: dict[str, int]) -> set:
        """What is still to be decided in q with the values of m put in: the same for two values, they do not matter to it.
        A variable read again further on is still that variable."""
        def key(k):
            if isinstance(k, Ways):
                return frozenset(frozenset(key(j) for j, _ in w) for w in k.ways)
            return re.sub(r"@0x[0-9a-f]+", "", sx.show(k.value)) + f" {k.cases} {k.rest} {k.no}" if isinstance(k, In) else \
                re.sub(r"@0x[0-9a-f]+", "", sx.show(k))

        ways = q.ways if isinstance(q, Ways) else [[(q, 0)]]
        kept = [[(key(k), self._holds(k, m)) for k, _ in w] for w in ways]
        return {frozenset(k for k, v in w if v is None) for w in kept if all(v is not False for _, v in w)}

    def _decided(self, opts: list[Option]) -> None:
        """What runs, elsewhere, only because an option set a variable, and what does not run then."""
        want: dict[tuple, list[Option]] = {}
        read = {a.const for c in self.cs for a, _, _ in c.words.flow.ex.loads.values() if a.op == "c"}
        for o in opts:
            for (what, at), (name, v) in list(o.sets.items()):  # flags & 0x100 may look at the second byte alone
                for k in range(1, self.wide.get((what, at), 0)) if what == ("mem",) else ():
                    if at + k in read:
                        o.sets.setdefault((what, at + k), (name, None if v is None else v >> 8 * k))
            for q in o.sets:
                want.setdefault(q, []).append(o)
        if not want:
            return
        for c in self.cs:
            loads = self._reads(c, want)
            if not loads or self.late():
                continue
            told_of: list[tuple[Option, Fact, str, list, list[str], set]] = []
            for f in c.facts:
                if self._noise(f):
                    continue
                g = self.p.own(f.site.target) if f.kind == "call" and f.site is not None else None
                args = f.site.args[:(self.p.nargs.get(g.lo) if g is not None else self.p.takes(f.site)[0]) or 0] if f.kind == "call" and f.site is not None else []
                picks = self._picks(c, f, args)
                here = {n for x in [q for q, _ in f.conds] + args + [q for way in picks.values() for _, qs in way for q, _ in qs] for n in self._syms(x) if n in loads}
                first = {n: v for n in here if (v := self._first(*loads[n])) is not None}
                for o in {id(o): o for n in here for o in want[loads[n][0]]}.values():
                    if any(d.at == f.at for d in o.does) or len(o.decides) > 200:
                        continue
                    mine = {n for n in here if loads[n][0] in o.sets}
                    given = {n: o.sets[loads[n][0]][1] for n in mine if o.sets[loads[n][0]][1] is not None}
                    how, left, bare = "", [], []  # bare: what still has to hold where the option is not given
                    for q, at in f.conds:
                        if not self._syms(q) & mine:
                            left.append((q, at))
                            bare.append((q, at))
                            continue
                        old = {n: v for n, v in first.items() if n in mine}
                        now, before = self._holds(q, given), self._holds(q, old)
                        bare += [] if before else [(q, at)]
                        if now is False:
                            how = "not with" if before is not False else "no"
                            if how == "no":
                                break
                        elif before is False and (now or all(n in given or len(want[loads[n][0]]) == 1 for n in self._syms(q) & mine)):
                            # it cannot run until the option is given, whatever else it needs (and where other options
                            # set the variable too, what this one gives it is known)
                            how = "not with" if how == "not with" else "with"
                            left += [] if now else [(q, at)]
                        elif now is True and before is not True:
                            # true with the option, open without it (`x == 0 or other`): the other way runs it too, so it
                            # is not what the option alone brings. Say that it depends on it, and keep the condition
                            how = how or "depends on"
                            left.append((q, at))
                        elif now is None:
                            how = how or ("depends on" if before is False or self._open(q, given) != self._open(q, old) else "")
                            left.append((q, at))
                    told, sure = ([], True) if how else self._told(c, f, args, picks, given, {n: v for n, v in first.items() if n in mine})
                    if told and not sure:
                        told, how, left = [], "depends on", f.conds
                    told_of.append((o, f, how, bare if how == "not with" else left, told, mine))
            for o, f, how, left, told, mine in self._copies(c, told_of):
                if how == "no" or not how and not told:
                    continue
                text, when = self._say(c, f, left)
                if told:  # it runs either way, and learns of the option
                    how, text = "changed by", f"{text} is given {' and '.join(told)}"
                through = ", ".join(dict.fromkeys(o.sets[loads[n][0]][0] for n in sorted(mine)))
                o.decides.append(Row(f.at, c.name, text, when, self._rank(f) + 2 * (how == "depends on"), f"{how} {{}}, through {through}", tuple({loads[n][0] for n in mine})))
        for o in opts:  # nothing hangs on it alone: say at least where it is looked at
            if not o.sets or o.decides:
                continue
            for c in self.cs:
                for at, q, _ in c.words.x.tests:
                    hit = [ps for n in q.syms() if n in c.words.flow.ex.loads
                           for ps in self._places(c, c.words.flow.ex.loads[n][0]) if ps in o.sets]
                    if hit and (t := c.words.cond(c.words.tested(q, at))):
                        self.out.names += [f"{ln} [in {c.name}]" for ln in c.words.name([t])]
                        o.decides.append(Row(at, c.name, f"a branch tests whether {c.words.fill(t)}", "", 2, f"after {{}}, through {o.sets[hit[0]][0]}"))

    def _consts(self, c: Contract, v: X, depth: int = 0) -> set[int | None]:
        """The constants a value is one of; None among them for anything else."""
        if v.op == "c":
            return {v.const}
        if depth > 6 or v.op not in ("ite", "zext", "s"):
            return {None}
        if v.op == "s":
            ways = c.words.flow.sources(v, 8) if v.a[0] in c.words.flow.meet else None
            return set().union(*(self._consts(c, y, depth + 1) if y != v else {None} for y in ways)) if ways else {None}
        return set().union(*(self._consts(c, y, depth + 1) for y in (v.a[1:] if v.op == "ite" else v.a[:1])))

    def _said(self, c: Contract, f: Fact) -> list[tuple]:
        """What tells a second copy of a line: its text, or for a call each set of constants that its arguments can be."""
        if f.kind != "call" or f.site is None:
            return [(_MARKED.sub("?", f.text),)]
        args = [sorted(self._consts(c, v), key=lambda k: (k is None, k or 0))[:8] for v in f.site.args[:self.p.takes(f.site)[0] or 0]]
        return [(c.words.callee(f.site), *k) for k in itertools.islice(itertools.product(*args), 32)]

    def _copies(self, c: Contract, rows: list) -> list:
        """The same rows, where a compiler wrote one statement out more than once: with -x the one copy runs and without
        it the other, and to a reader both are one line. What runs either way is left out; what a copy may run in some
        other case only depends on the option."""
        copies: dict[tuple, set[int]] = {}
        keys = {id(f): self._said(c, f) for f in c.facts}
        for f in c.facts:
            for k in keys[id(f)]:
                copies.setdefault(k, set()).add(f.at)
        hows: dict[tuple[int, int], set[tuple[str, str]]] = {}
        for o, f, how, left, _, _ in rows:
            hows.setdefault((id(o), f.at), set()).add((how, c.words.when(left)))
        out = []
        for o, f, how, left, told, mine in rows:
            others = [hows.get((id(o), at), {("", "")}) for at in set().union(*(copies[k] for k in keys[id(f)])) if at != f.at]
            if how in ("with", "not with") and any(h not in (how, "no") for hs in others for h, _ in hs):
                if ("not with" if how == "with" else "with", c.words.when(left)) in {x for hs in others for x in hs}:
                    continue
                how, left = "depends on", f.conds
            out.append((o, f, how, left, told, mine))
        return out

    def _reads(self, c: Contract, want) -> dict[str, tuple[tuple, int]]:
        """The names of values read from the places in want -> (place, bytes); also where ways join that all read it."""
        out: dict[str, tuple[tuple, int]] = {}
        for n, (a, size, _) in c.words.flow.ex.loads.items():
            ps = self._places(c, a)
            if len(ps) == 1 and (q := next(iter(ps))) in want:
                out[n] = q, size
        out |= {n: (q, 8) for q in want if q[0] == ("reg", c.lo) for n in self.web.get(q, (q[1],))}
        more = bool(out)
        while more:
            more = False
            for n, ways in c.words.flow.meet.items():
                if n in out or not ways:
                    continue
                vs = [v.a[0] if v.op == "zext" else v for _, v in ways]
                got = {out.get(v.a[0]) if v.op == "s" else None for v in vs if v.op != "c"}
                if len(got) != 1 or None in got:
                    continue
                q, w = got.pop()
                if any(v.op == "c" for v in vs):  # where the options are not even looked at, a variable kept in a register is what it was
                    if q not in self.out.start:
                        continue
                    past = c.words.flow._after(int(q[1].rsplit("~", 1)[1], 16), int(n.rsplit("~", 1)[1], 16), True)
                    if any(v.op == "c" and (p in past or v.const != self.out.start[q]) for (p, _), v in zip(ways, vs)):
                        continue
                out[n], more = (q, w), True
        return out

    def _syms(self, q) -> set[str]:
        if isinstance(q, Ways):
            return {n for w in q.ways for k, _ in w for n in self._syms(k)}
        return q.value.syms() if isinstance(q, In) else q.syms()

    # ---------------------------------------------------------------- what it prints
    def _printers(self) -> dict[int, tuple[int, object, str | None, bool]]:
        """Functions of the program that print the text they are given -> (which argument, stream, the
        format it goes into or None, whether they always do)."""
        out: dict[int, tuple[int, object, str | None, bool]] = {}
        for _ in range(3):
            n = len(out)
            for c in self.cs:
                if c.lo in out:
                    continue
                rows = []
                for s, blk in c.words.x.calls:
                    p = self._print_of(s, out, c)
                    if p is None or p[1] is None or p[0] not in ("stdout", "stderr", BOTH, "the system log"):
                        continue
                    k, fmt = self._mine(p[1]), p[3]
                    if k is None and not c.words.flow.needed(blk) and p[3] is None and self.p.own(s.target) is None:
                        fmt = self.p.text_at(p[1].const)  # fprintf(stderr, "prog: %s\n", its argument)
                        at = PRINTS[libsigs.bare(s.name)][1] + 1
                        most = libsigs.conversions(fmt)[0] if fmt and "%s" in fmt else 0
                        k = next((j for v in s.args[at:at + most] if (j := self._mine(v)) is not None), None)
                    if k is not None:
                        rows.append((k, p[0], fmt, p[4] and not c.words.flow.needed(blk)))
                if rows:
                    k, stream, fmt, sure = next((r for r in rows if r[3]), rows[0])
                    if not sure:
                        stream = " or ".join(sorted({w for r in rows if r[0] == k for w in r[1].split(" or ")}))
                    out[c.lo] = k, stream, fmt, sure
            if len(out) == n:
                break
        return out

    def _mine(self, v: X) -> int | None:
        """Which of its function's arguments a value is, as it was given."""
        v = v.a[0] if v.op in ("trunc", "zext", "sext") else v
        v = v.a[0] if v.op == "trunc" else v
        return next((j for j, r in enumerate(self.p.regs) if v is sx.S(r + "0")), None)

    def _print_of(self, s: Site, printers: dict, c: Contract) -> tuple[str | None, X | None, str, str | None, bool] | None:
        """(stream, the text's address, the function, the format it goes into, whether it always prints it) when a call prints a text."""
        g = self.p.own(s.target)
        if g is not None:
            if g.lo in printers and len(s.args) > printers[g.lo][0]:
                k, stream, fmt, sure = printers[g.lo]
                return stream, s.args[k], g.name, fmt, sure
            return None
        n = libsigs.bare(s.name or "")
        if n not in PRINTS:
            return None
        where, k = PRINTS[n]
        if len(s.args) <= k:
            return None
        if where == "fd":
            where = {1: "stdout", 2: "stderr"}.get(s.args[0].const, "a file")
        elif isinstance(where, int):
            names = self._streams(c, s.args[where])
            where = BOTH if names == {"stdout", "stderr"} else names.pop() if names in ({"stdout"}, {"stderr"}) else "a file"
        return where, s.args[k], n, None, True

    def _streams(self, c: Contract, v: X) -> set[str | None]:
        """The names of the streams a value can be; also of one read through a choice of two addresses."""
        flow, out = c.words.flow, set()

        def ends(x: X) -> list[X]:
            return [z for y in flow.sources(x, 8) or [] for z in ([y.a[1], y.a[2]] if y.op == "ite" else [y])]

        for y in ends(v):
            t = c.words.val(y)
            if t not in ("stdout", "stderr") and y.op == "s" and y.a[0] in flow.ex.loads:
                out |= {(c.words.val(z) or "").removeprefix("&") for z in ends(flow.ex.loads[y.a[0]][0])}
            else:
                out.add(t)
        return out

    def _texts(self, c: Contract, v: X) -> list[str]:
        """The constant texts a value can point to."""
        out = []
        for y in c.words.flow.sources(v, 8) or []:
            for z in ([y.a[1], y.a[2]] if y.op == "ite" else [y]):
                t = self.p.text_at(z.const)
                if t:
                    out.append(t)
        if not out:  # one of a table of texts, printed in a loop
            y = peel(v)
            a = c.words.flow.ex.loads[y.a[0]][0] if y.op == "s" and y.a[0] in c.words.flow.ex.loads else None
            roots = c.words.flow.roots(a) if a is not None else set()
            if len(roots) == 1 and next(iter(roots))[0] == "const" and a.op != "c":
                at = min(roots)[1]
                for k in range(200):
                    t = self.p.text_at(self.b.pointer_at(at + 8 * k))
                    if t is None:
                        break
                    out.append(t)
        return list(dict.fromkeys(out))

    def _statuses(self) -> None:
        """Exit statuses of the program's functions that never come back (None: not a constant; ("arg", n):
        the one it is given as argument n)."""
        lo_of = {c.lo for c in self.cs if c.never_returns}
        for _ in range(4):
            for lo in lo_of:
                got: set = set()
                for s, _ in self.at[lo].words.x.calls:
                    got |= self._exit_of(s, self.at[lo])
                self.statuses[lo] = got

    def _quits(self) -> set[int]:
        """Functions that may end the program, themselves or in one they call."""
        out: set[int] = set()
        up: dict[int, set[int]] = {}
        for c in self.cs:
            for s, _ in c.words.x.calls:
                g = self.p.own(s.target)
                if g is not None:
                    up.setdefault(g.lo, set()).add(c.lo)
                    if g.lo not in self.at:
                        out.add(g.lo)  # not read: it may
                elif s.noreturn or libsigs.bare(s.name or "") in interface.EXITS:
                    out.add(c.lo)
        todo = list(out)
        while todo:
            for k in up.get(todo.pop(), ()):
                if k not in out:
                    out.add(k)
                    todo.append(k)
        return out

    def _exit_of(self, s: Site, c: Contract) -> set:
        """The exit statuses a call can end the program with; empty when it comes back."""
        g = self.p.own(s.target)
        if g is not None:
            got = self.statuses.get(g.lo, set())
            return {e for v in got for e in (self._status(s.args[v[1]], c, s.at) if isinstance(v, tuple) and v[1] < len(s.args) else {v})}
        n = libsigs.bare(s.name or "")
        if n not in interface.EXITS or not s.args or n == "error" and s.args[0].const == 0:
            return set()
        return self._status(s.args[0], c, s.at)

    def _status(self, v: X, c: Contract, at: int) -> set:
        k = self._mine(v)
        if k is not None:
            return {("arg", k)}
        flow, here = c.words.flow, (c.words.x.owner[at], at)  # what it is there: the 0 that a sum began as is no status once the loop has run
        return {None if y.const is None else y.const & 0xFF for y, path in flow.expand(v, here, 6) or [(v, None)] if flow.runs(path, flow.along(path, here), here)}

    def _fate(self, c: Contract, blk: int, at: int) -> str:
        """How the program ends after this point, when every way on ends it one way."""
        x, seen, todo = c.words.x, set(), [(blk, at)]
        came: dict[int, set[int]] = {}  # block -> those the way here came through
        ends: list[tuple[str, X | None, set, int]] = []
        by: dict[int, list[Site]] = {}
        for s, k in x.calls:
            by.setdefault(k, []).append(s)
        while todo:
            k, a = todo.pop()
            if k in seen:
                continue
            seen.add(k)
            if len(seen) > 60:
                return ""
            here = [s for s in sorted(by.get(k, []), key=lambda s: s.at) if s.at >= a]
            s = next((s for s in here if self._exit_of(s, c)), None)
            if any((g := self.p.own(q.target)) is not None and g.lo in self.quits and not self._exit_of(q, c) for q in here if s is None or q.at < s.at):
                return ""  # that one may end it first
            if s is not None:
                own = self.p.own(s.target) is not None
                ends.append(("exit", None if own else s.args[0], self._exit_of(s, c) if own else set(), k))
                continue
            ends += [("return", v, set(), k) for _, v, q in x.rets if q == k]
            for t in x.body.blocks[k].succs:
                came.setdefault(t, set()).add(k)
                todo.append((t, 0))
        out: set = set()
        for kind, v, known, k in ends:
            rows = c.words.flow.expand(v, (k, x.body.blocks[k].end), 8) or [(v, [])] if v is not None else []
            rows = [(y, path) for y, path in rows if all(t not in came or p in came[t] for p, t in path or [])]
            out |= {(kind, e) for e in known}
            out |= {(kind, c.words.settled(y, c.words.flow.along(path, (k, x.body.blocks[k].end))).const) for y, path in rows}
        if len(out) != 1:
            return ""
        kind, v = out.pop()
        if not isinstance(v, int):
            return ""
        if kind == "exit":
            return f"; then the program ends with exit status {v & 0xFF}"
        return f"; then main returns, exit status {v & 0xFF}" if c.lo == self.main else f"; then {c.name} returns {sx.signed(v & 0xFFFFFFFF, 32)}"

    def printed(self) -> None:
        helps: dict[tuple[int, int], list[tuple[int, str]]] = {}  # what is printed in one go
        for c in self.cs:
            if self.late():
                break
            for f in c.facts:
                if f.kind != "call" or f.site is None:
                    continue
                got = self._print_of(f.site, self.printers, c)
                if got is None:
                    continue
                stream, v, how, fmt, sure = got
                texts = self._texts(c, v)
                given = texts[:4] if fmt else []  # what goes into the format
                if fmt and texts:
                    texts = [fmt]
                elif len(texts) == 1 and "%s" in texts[0] and self.p.own(f.site.target) is None and libsigs.bare(f.site.name or "") in PRINTS:
                    at = PRINTS[libsigs.bare(f.site.name)][1] + 1
                    given = [t for a in f.site.args[at:at + libsigs.conversions(texts[0])[0]] for t in self._texts(c, a)][:4]
                helps.setdefault((c.lo, f.block), []).extend((f.at, t) for t in texts)
                if not texts:
                    continue
                text, when = self._say(c, f, f.conds)
                where = {"a file": "a file it has open"}.get(stream, stream)
                said = " or ".join(f'"{escape(t[:240 // min(len(texts), 4)])}"' for t in texts[:4])
                if given:
                    said += " with " + ", ".join(f'"{escape(t[:120 // len(given)])}"' for t in given)
                extra = " and the system's error text" if how in ADDS_ERRNO and self.p.own(f.site.target) is None else ""
                row = Row(f.at, c.name, f"message to {where}{'' if sure else f', if {how} passes it on'}: {said}{extra}", when)
                if stream == "stderr" or extra:
                    row.text += self._fate(c, f.block, f.at)
                    self.out.messages.append(row)
                else:
                    row.text = row.text.replace("message", "text", 1)
                    self.out.prints.append(row)
        for (lo, _), rows in helps.items():
            whole = "".join(t if t.endswith("\n") else t + "\n" for _, t in rows)
            if not interface.USAGE_RE.search(whole) or sum(bool(_HELP.match(ln)) for ln in whole.splitlines()) < 1 and "usage" not in whole.lower():
                continue
            name = self.at[lo].name
            here = [Row(at, name, ln.rstrip()) for at, t in rows for ln in t.splitlines() if ln.strip()]
            if interface.USAGE_RE.search(whole) and (len(here) > 1 or "usage" in whole.lower()):
                self.out.help += here
                at = {r.at for r in here}
                self.out.messages = [m for m in self.out.messages if m.at not in at]
                self.out.prints = [m for m in self.out.prints if m.at not in at]
        self._describe()

    def _describe(self) -> None:
        """Gives each option the lines of the help text about it."""
        cur: tuple[Option, int] | None = None
        for r in self.out.help:
            m = _HELP.match(r.text)
            lead = len(r.text.expandtabs()) - len(r.text.expandtabs().lstrip())
            if m and (names := list(dict.fromkeys(_NAMES.findall(m[1])))):
                value = "a value" if re.search(r"[ =\[]<?[A-Za-z]", _NAMES.sub("-", m[1]).strip("- ,|/")) or re.search(r"[= ](?:<?[A-Za-z]|#)", m[1].split(names[-1])[-1]) else ""
                cur = Option(names, value), lead
                self.out.options.append(cur[0])
            elif cur is None or lead <= cur[1] + 2 or r.text.lstrip().startswith("-"):
                cur = None
                continue
            cur[0].help.append(r)

    def _help_texts(self) -> list[str]:
        """The texts that read as the program's help. First the help that was seen printed. A program may also print
        its help through a function of its own, or through gettext, and then no print of the text is seen: a
        constant text handed to any call counts as well when it reads as help. A text a compare is given ("-v") does
        not read so."""
        out = list(dict.fromkeys(r.text for r in [*self.out.help, *(h for x in self.out.options for h in x.help)]))
        seen: set[int] = set()
        for c in self.cs:
            for f in c.facts:
                for a in f.site.args[:6] if f.kind == "call" and f.site is not None else ():
                    if a.const is None or a.const in seen:
                        continue
                    seen.add(a.const)
                    t = _TYPED.sub("", self.p.text_at(a.const, 20000) or "")
                    if len(t) >= 12 and _HELPLIKE.search(t):
                        out.append(t)
        return out

    def _named(self) -> list[str]:
        """Every option the program's help texts name: -x and --long wherever they stand in one. A run in square
        brackets (usage: tool [-abc] file) is its letters, unless a line of the help is about that run as one
        option. -Dsym is -D when the code reads -D as an option that takes a value: the help wrote what it takes
        next to it. -lt in a sentence is -l and -t when each is an option a line of the help begins with. A number
        (-1) is an option only where a line begins with it."""
        text = _TYPED.sub("", "\n".join(self._help_texts()))
        runs = {m[1] for m in re.finditer(r"\[\s*-([A-Za-z0-9]{2,})\s*\]", text)}
        read = {n.rstrip("=."): x for x in self.out.options if x.does or x.decides or x.tests or x.sets or x.listed for n in x.names}
        heads = set(re.findall(r"(?m)^\s*(-[A-Za-z0-9?])(?![\w-])", text))
        out: list[str] = []
        for n in dict.fromkeys(_NAMES.findall(text)):
            n = n.rstrip("-_.")
            first = re.search(rf"(?m)^\s*{re.escape(n)}(?![\w-])", text) is not None
            if len(n) < 2 or n[1:].isdigit() and not first:
                continue
            if n[1] == "-" or len(n) == 2 or n in read:
                out.append(n)
            elif n[1:] in runs and not first:
                out += [f"-{ch}" for ch in n[1:]]
            elif (x := read.get(n[:2])) is not None and x.value:
                out.append(n[:2])
            elif not first and all(f"-{ch}" in heads or f"-{ch}" in read for ch in n[1:]):
                out += [f"-{ch}" for ch in n[1:]]
            else:
                out.append(n)
        return list(dict.fromkeys(out))

    # ---------------------------------------------------------------- how it ends, what it opens
    def ends(self) -> None:
        for c in self.cs:
            for f in c.facts:
                if f.kind == "call" and f.site is not None:
                    n = libsigs.bare(f.site.name or "")
                    g, e = self.p.own(f.site.target), self._exit_of(f.site, c)
                    if e and (g is None or any(isinstance(v, tuple) for v in self.statuses.get(g.lo, ()))):
                        ways = c.words.flow.expand(f.site.args[0], (f.block, f.at), 6) if g is None else None
                        if ways and len(ways) > 1:  # one exit() that several ends of the program share
                            rows = [(None if y.const is None else y.const & 0xFF, conds) for y, path in ways
                                    if c.words.flow.runs(path, conds := c.words.flow.along(path, (f.block, f.at)), (f.block, f.at))]
                        else:
                            rows = [(v if isinstance(v, int) else None, f.conds) for v in sorted(e, key=str) if not isinstance(v, tuple)]
                        for v, conds in rows:
                            self.out.exits.setdefault(-1 if v is None else v, []).append(Row(f.at, c.name, *self._say(c, f, conds)))
                    elif n in OPENS and self.p.own(f.site.target) is None:
                        k, _ = OPENS[n]
                        if len(f.site.args) > k and self._texts(c, f.site.args[k]):
                            self.out.files.append(Row(f.at, c.name, *self._say(c, f, f.conds)))
                    elif n in ("getenv", "secure_getenv") and f.site.args and self._texts(c, f.site.args[0]):
                        self.out.env.append(Row(f.at, c.name, *self._say(c, f, f.conds)))
                    elif n in SCANS and len(f.site.args) > SCANS[n] and self._texts(c, f.site.args[SCANS[n]]):
                        self.out.inputs.append(Row(f.at, c.name, *self._say(c, f, f.conds)))
                    elif n in SPLITS and self._texts(c, f.site.args[1]):
                        self.out.inputs.append(Row(f.at, c.name, *self._say(c, f, f.conds)))
                elif f.kind == "return" and c.lo == self.main:
                    text, when = self._say(c, f, f.conds)
                    v = f.value.const if f.value is not None else None
                    self.out.exits.setdefault(-1 if v is None else v & 0xFF, []).append(
                        Row(f.at, c.name, text.replace("return ", "main returns ", 1) if v is None else f"main returns {v & 0xFF}", when))

    # ---------------------------------------------------------------- the record
    def write(self) -> Behaviour:
        self.printed()
        self.options()
        self.ends()
        o = self.out
        seen: set[str] = set()

        def group(title: str, rows: list[str]) -> None:
            rows = [x for x in dict.fromkeys(rows) if x not in seen]
            seen.update(rows)
            if rows:
                o.groups.append((title, rows))

        def some(title: str, rows: list[str], n: int) -> None:
            group(title, rows[:n] + ([f"; {title.lower()}: {len(rows) - n} more"] if len(rows) > n else []))

        def best(rows: list[Row], n: int) -> list[Row]:
            keep = {id(r) for r in sorted(rows, key=lambda r: r.rank)[:n]}
            return [r for r in rows if id(r) in keep]

        for x in o.options:
            who = ", ".join(x.names) + (f" (takes {x.value})" if x.value else "")
            L = [f'{r.at:#x}: help for {who}: "{escape(r.text.strip()[:240])}" [in {r.func}]' for r in {r.text: r for r in reversed(x.help)}.values()]
            L += [f"{r.at:#x}: {who}: {r.text}{r.when} [in {r.func}]" for r in best(x.does, PER_OPTION)]
            if len(x.does) > PER_OPTION:
                L.append(f"; {who}: and {len(x.does) - PER_OPTION} more things")
            sure = [r for r in x.decides if r.rank < 2]
            L += [f"{r.at:#x}: {r.how.format(x.names[0])}: {r.text}{r.when} [in {r.func}]"
                  for r in best(sure, PER_OPTION) + [r for r in x.decides if r.rank >= 2][:max(0, 3 - len(sure))]]
            if len(x.decides) > max(3, min(len(sure), PER_OPTION)):
                L.append(f"; {who}: {len(x.decides) - max(3, min(len(sure), PER_OPTION))} more things depend on it")
            if not x.does and not x.decides:
                kept = [f"{name} to {v}" for name, v in x.sets.values() if v is not None][:1]
                L += [f"{r.at:#x}: {who}: a branch tests for it" + (f" and sets {kept[0]}; what that changes" if kept else "; what it sets or runs")
                      + f" was not found [in {r.func}]" for r in x.tests[:2]]
            group(who, L)
        said = {n.rstrip("=.") for x in o.options if x.does or x.decides for n in x.names}
        o.named = self._named()
        o.bare = bare = [n for n in o.named if n.rstrip("=") not in said]
        if bare:
            group("Options with no line", [f"; the program's help names {len(bare)} option{'s' if len(bare) > 1 else ''} that no line above "
                                           f"explains: {', '.join(bare[:80])}" + (f" and {len(bare) - 80} more" if len(bare) > 80 else "")])
        help_ats = {(r.at, r.text) for x in o.options for r in x.help}
        group("Help text", [f'{r.at:#x}: help text: "{escape(r.text[:240])}" [in {r.func}]'
                            for r in {r.text: r for r in reversed(o.help)}.values() if (r.at, r.text) not in help_ats][::-1])
        some("Messages", [r.line() for r in o.messages], 80)
        L = []
        for st, rows in sorted(o.exits.items(), key=lambda r: (r[0] < 0, r[0])):
            what = f"exit status {st if st >= 0 else 'computed'}"
            L += [f"{r.at:#x}: {what}: {r.text}{r.when} [in {r.func}]" for r in rows[:12]]
            if len(rows) > 12:
                L.append(f"; {what}: at {len(rows) - 12} more places")
        group("Exit statuses", L)
        some("Files and programs", [f"{r.at:#x}: file or program: {r.text}{r.when} [in {r.func}]" for r in o.files], 30)
        some("Environment variables", [f"{r.at:#x}: environment: {r.text}{r.when} [in {r.func}]" for r in o.env], 20)
        some("Input formats", [f"{r.at:#x}: input format: {r.text}{r.when} [in {r.func}]" for r in o.inputs], 20)
        some("Output", [r.line() for r in o.prints], 80)
        left, kept = MAX_LINES, []
        for title, rows in o.groups:
            if left:
                kept.append((title, rows[:left]))
            left = max(0, left - len(rows))
        n = sum(len(rows) for _, rows in o.groups) - sum(len(rows) for _, rows in kept)
        o.groups = kept
        used = set(re.findall(r"\b[rv]\d+\b", " ".join(x for _, rows in kept for x in rows)))
        group("Names used above", [n for n in dict.fromkeys(o.names) if (m := re.search(r": (v\d+) is ", n)) and m[1] in used][:40])
        if n:
            o.groups.append(("", [f"; and {n} more lines"]))
        if self.cut and o.groups:
            o.groups.append(("", ["; the time ran out before every function was looked at for this"]))
        o.lines = [x for _, rows in o.groups for x in rows]
        return o


def compute(b, p: Program, contracts: list[Contract], deadline: float | None = None) -> Behaviour:
    """deadline: on time.monotonic()'s clock; what is found by then is kept."""
    return Outside(b, p, contracts, deadline).write()
