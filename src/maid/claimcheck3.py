"""Conditional statements in claims: "returns 1 if they match, and 0 otherwise", "exits when
sub_1290 returns non-zero", "jumps to 0x18e8 if edi is greater than 1".

On the hand-graded banks a claim with a condition was true 70% of the time against 86% for the rest
(docs/ACCURACY.md, iteration 9): the model reads the branch and gets its direction wrong. The
direction is a fact of the code, so it is computed: the condition becomes a predicate over the
function's symbolic values, the consequence something a path does, and both are evaluated together on
sampled inputs of every path (symex.py).

- refuted: on no path and no sampled input where the condition holds does the consequence happen, and
  it does happen where the condition fails: the claim has the branch backwards (or, for "exits", the
  function has no exit in it at all);
- held: it happens on every one where the condition holds;
- anything else says nothing. A condition whose subject is not found as the operand of a real branch,
  a path cut at the loop cap that the condition allows, or a wording outside the patterns is not read.

Where a word has two readings (signed or unsigned, 32 or 64 bits, "read succeeds" as > 0 or >= 0)
every reading must agree before a claim is refuted.
"""

from __future__ import annotations

import itertools
import re

from . import symex as sx
from .symex import C, S, X

_N = r"(-?\s?0x[0-9a-fA-F]+|-?\s?\d[\d,]*)"
_REL = [  # (pattern, relation, takes a number)
    (r"(?:is\s+|are\s+)?(?:less\s+than\s+or\s+equal\s+to|at\s+most|no\s+(?:more|greater)\s+than|not\s+greater\s+than|<=|≤)\s*", "le", True),
    (r"(?:is\s+|are\s+)?(?:greater\s+than\s+or\s+equal\s+to|at\s+least|no\s+less\s+than|not\s+less\s+than|>=|≥)\s*", "ge", True),
    (r"(?:is\s+|are\s+)?(?:less\s+than|below|under|smaller\s+than|<)\s*", "lt", True),
    (r"(?:is\s+|are\s+)?(?:greater\s+than|more\s+than|above|larger\s+than|over|>)\s*|exceeds?\s+", "gt", True),
    (r"(?:is\s+not\s+(?:equal\s+to\s+)?|does\s+not\s+equal\s+|differs\s+from\s+|!=\s*)", "ne", True),
    (r"(?:is\s+equal\s+to\s+|equals\s+|==\s*|is\s+)", "eq", True),
]
_ZERO = [
    (r"is\s+(?:non-?zero|not\s+(?:zero|null)|non-?null|valid)\b|!=\s*(?:0|null)\b", "ne"),
    (r"is\s+(?:zero|null|invalid)\b|==\s*(?:0|null)\b", "eq"),
    (r"is\s+positive\b", "gt"), (r"is\s+negative\b", "lt"), (r"is\s+non-?positive\b", "le"),
]
_ARG = {"edi": "rdi", "esi": "rsi", "edx": "rdx", "ecx": "rcx", "r8d": "r8", "r9d": "r9"}
_REGS = r"(?:rdi|rsi|rdx|rcx|r8d?|r9d?|edi|esi|edx|ecx)"
_CALLEE = r"(sub_[0-9a-fA-F]+|[A-Za-z_]\w*(?:@plt)?)"
CMPS = {"strcmp", "strncmp", "memcmp", "wcscmp", "strcasecmp", "strncasecmp", "bcmp", "wcsncmp", "_stricmp",
        "lstrcmpA", "lstrcmpW", "lstrcmpiA", "lstrcmpiW", "strcmpi"}
NULL_FAILS = {"fopen", "fopen64", "malloc", "calloc", "realloc", "getenv", "strchr", "strstr", "strdup", "popen",
              "opendir", "fgets", "secure_getenv", "strrchr", "fdopen", "dlopen", "dlsym"}
NEG_FAILS = {"ptrace", "open", "open64", "openat", "socket", "connect", "bind", "listen", "accept", "read", "write",
             "recv", "send", "fork", "pipe", "stat", "fstat", "lseek", "mprotect", "execve", "unlink", "ioctl"}
EXITS = {"exit", "_exit", "_Exit", "quick_exit", "abort", "ExitProcess", "__stack_chk_fail", "__fortify_fail",
         "__assert_fail", "TerminateProcess", "err", "errx", "verr", "verrx"}
STATUS = {"exit", "_exit", "_Exit", "quick_exit", "ExitProcess", "err", "errx", "verr", "verrx"}  # status first
MAY_EXIT = EXITS | {"error", "longjmp", "siglongjmp", "__cxa_throw", "pthread_exit", "ExitThread", "raise", "kill", "__cxa_rethrow"}
PRINTS = {  # output calls -> the arguments written as they are
    "puts": (0,), "fputs": (0,), "perror": (0,), "fwrite": (0,), "write": (1,), "MessageBoxA": (1, 2), "OutputDebugStringA": (0,),
    "wprintf": (), "MessageBoxW": ()}  # wide text is not read
FORMATS = {"printf": 0, "fprintf": 1, "dprintf": 1, "__printf_chk": 1, "__fprintf_chk": 2, "syslog": 1}  # -> the format
_WRITES = re.compile(r"put|print|write|ostream|console|message|syslog|perror|warn|^v?errx?$|^send|^error|display|splice", re.IGNORECASE)
_DIRECTIVE = re.compile(r"%(?:%|[-+ #0']*\d*(\.\d+)?(?:hh|h|ll|l|j|z|t|L|q)?([diouxXcspnfFeEgGaAm]))")
_IF = re.compile(r"\b(only\s+if|only\s+when|if|when|unless)\b\s+(so\b|not\b(?=\s*,)|)", re.IGNORECASE)
_BREAK = re.compile(r"[;.](?=\s|$)|,\s+(?:and\s+)?(?=if\b|when\b)|:\s")
# the condition goes on after the part that was read ("or zero", "and esi is 3", ", 7 or 9"); a second
# consequence or an "otherwise" after "and" is no part of it
_MORE = re.compile(r"\s*(?:\([^)]{0,60}\)\s*)?(?:,?\s*(?:and|or|but|while|as\s+well\s+as)\b(?!\s+(?:(?:then|also|it|the\s+function|sub_\w+)\s+)*"
                   r"(?:returns?|returning|calls?|calling|invok\w+|jumps?|jumping|branch\w*|goes|skips?|exits?|exiting|terminat\w+|"
                   r"aborts?|aborting|prints?|printing|displays?|outputs?|otherwise|if|when|-?(?:0x)?[0-9a-fA-F]+(?:\s*\([^)]*\))?\s+(?:otherwise|if|when)|"
                   r"(?:true|false|zero|null)\s+(?:otherwise|if|when))\b)|,?\s*-?(?:0x[0-9a-fA-F]+|\d+)\b(?!\s*(?:\([^)]*\)\s*)?(?:otherwise|if)\b))", re.IGNORECASE)
_HEAD = r"\b(?:then\s+|it\s+|immediately\s+)?"
_NEG = re.compile(r"\b(?:not|never|without|cannot|no\s+longer|neither|nor|instead\s+of|except|other\s+than|but|even|regardless)\b|n't\b", re.IGNORECASE)


def _int(s: str) -> int:
    s = s.replace(",", "").replace(" ", "")
    neg = s.startswith("-")
    s = s.lstrip("-")
    v = int(s, 16) if s.lower().startswith("0x") else int(s)
    return -v if neg else v


def _rel(op: str, y: X, k: int, signed: bool = True) -> X:
    lt, le = ("slt", "sle") if signed else ("ult", "ule")
    c = C(k & sx.mask(y.w), y.w)
    return {"eq": lambda: sx.cmp("eq", y, c), "ne": lambda: sx.lnot(sx.cmp("eq", y, c)),
            "lt": lambda: sx.cmp(lt, y, c), "le": lambda: sx.cmp(le, y, c),
            "gt": lambda: sx.lnot(sx.cmp(le, y, c)), "ge": lambda: sx.lnot(sx.cmp(lt, y, c))}[op]()


class _OutOfRange(ValueError):
    pass


def _said(op: str, y: X, k: int, signed: bool = True) -> X:
    """_rel for a number a claim states. One the operand cannot hold ("edi is less than 4294967296") would
    wrap into another condition, so it is refused."""
    lo = -(1 << y.w - 1) if signed or op in ("eq", "ne") else 0
    hi = 1 << (y.w - 1 if signed and op not in ("eq", "ne") else y.w)
    if not lo <= k < hi:
        raise _OutOfRange(k)
    return _rel(op, y, k, signed)


def _atoms(x: X, out: set) -> None:
    """The compares in a condition or a returned value: (operand, constant, signed)."""
    if x.op in ("slt", "sle", "ult", "ule"):
        a, b = x.a
        for y, k in ((a, b), (b, a)):
            if k.op == "c" and y.op != "c":
                out.add((y, k.a[0], x.op[0] == "s"))
    elif x.op == "eq" and x.a[1].op == "c" and x.a[1].a[0] == 0:
        d = x.a[0]
        if d.op == "lin" and len(d.a[1]) == 1 and d.a[1][0][1] == 1:
            out.add((d.a[1][0][0], -d.a[0] & sx.mask(d.w), None))
        else:
            out.add((d, 0, None))
    for k in x.a:
        if isinstance(k, X) and k.w >= 1 and x.op in ("lnot", "land", "lor", "ite", "zext", "sext", "trunc"):
            _atoms(k, out)


def _sources(*xs: X) -> set:
    """What the expressions take from outside the function's inputs: loads from memory, results of calls."""
    out: set = set()
    todo = list(xs)
    while todo:
        x = todo.pop()
        if x.op == "ld" or x.op == "s" and x.a[0].startswith("ret@"):
            out.add(x)
        todo += sx._kids(x)
    return out


class CondShapes:
    """The conditional shape of claimcheck.Checker."""

    # ------------------------------------------------------------------ conditions
    def _branch_atoms(self, f) -> set:
        got: set = set()
        for p in self.paths(f):
            for c in p.cond:
                _atoms(c, got)
            if p.ret is not None and not p.end == "cap":
                _atoms(p.ret, got)
        return got

    def _one_site(self, f, names) -> int | None:
        sites = {c.site for c in self.calls([f]) if (c.name or "").split("@")[0] in names}
        return next(iter(sites)) if len(sites) == 1 else None

    def _call_site_of(self, f, name: str) -> int | None:
        nm = name.split("@")[0]
        if nm.lower().startswith("sub_"):
            t = int(nm[4:], 16)
            sites = {c.site for c in self.calls([f]) if c.target == t}
        else:
            sites = {c.site for c in self.calls([f]) if (c.name or "").split("@")[0] == nm}
        return next(iter(sites)) if len(sites) == 1 else None

    def _on_result(self, f, site: int, op: str, k: int) -> list[X]:
        r = S(f"ret@{site:#x}")
        both = [r, sx.trunc(r, 32)]
        tested = {a for a, _, _ in self._branch_atoms(f)}  # the width a branch really tests, when one does
        return [_said(op, x, k) for x in ([x for x in both if x in tested] or both)]

    def _predicates(self, f, said: str, before: str | None = None) -> tuple[list, int] | None:
        """Every reading of the condition at the start of `said` (a predicate, or a pair of it and its
        opposite where that is not the plain negation), and where its words end."""
        st = re.match(r"\s*(?:the\s+)?(?:(?:condition|case)\s+that\s+)?", said).end()
        s = said[st:]
        # a compare function's outcome: "they match", "the input matches", "the strings are equal"
        m = re.match(r"(?:they|both|it|(?:the\s+)?(?:two\s+)?(?:input|string|strings|password|value|values|inputs|bytes|"
                     r"argument|input\s+string|comparison|result)(?:\s+\([^)]{0,30}\))?)\s+(?:exactly\s+)?"
                     r"(match(?:es)?|are\s+(?:equal|identical|the\s+same)|(?:do|does)\s+not\s+match|"
                     r"(?:don't|doesn't)\s+match|differs?|are\s+(?:different|not\s+equal)|mismatch(?:es)?)\b", s, re.I)
        if m:
            site = self._one_site(f, CMPS)
            if site is None:
                return None
            eq = not re.search(r"not|n't|differ|mismatch", m.group(1), re.I)
            return [_said("eq" if eq else "ne", sx.trunc(S(f"ret@{site:#x}"), 32), 0)], st + m.end()
        # a callee's result: "sub_1290 returns non-zero", "ptrace fails"
        m = re.match(r"(?:the\s+)?(?:(?:return\s+value|result)\s+(?:of|from)\s+)?(?:the\s+)?(?:call\s+to\s+)?" + _CALLEE
                     + r"(?:\s+call)?(?:\s+at\s+0x[0-9a-fA-F]+)?\s+", s)
        if m and not re.fullmatch(_REGS, m.group(1), re.I):
            name = m.group(1).split("@")[0]
            rest = s[m.end():]
            site = self._call_site_of(f, name)
            if site is not None:
                w = re.match(r"(fails|failed|succeeds|succeeded)\b", rest, re.I)
                if w:
                    bad = w.group(1).lower().startswith("fail")
                    if name in NULL_FAILS:
                        return self._on_result(f, site, "eq" if bad else "ne", 0), st + m.end() + w.end()
                    if name in NEG_FAILS:  # success is >= 0; "the read succeeded" is as often > 0
                        ps = self._on_result(f, site, "lt" if bad else "ge", 0) + \
                             self._on_result(f, site, "le" if bad else "gt", 0)
                        return ps, st + m.end() + w.end()
                    return None
                v = re.match(r"returns?\s+(?:a\s+)?(?:(non-?zero|non-?null|zero|null|true|false|(?:a\s+)?negative|"
                             r"(?:a\s+)?positive)\b|" + _N + r"\b)", rest, re.I)
                if v and v.group(1):
                    op = {"n": "ne", "z": "eq", "t": "ne", "f": "eq", "p": "gt"}[v.group(1).lower().removeprefix("a ")[0]]
                    if "null" == v.group(1).lower():
                        op = "eq"
                    if "negative" in v.group(1).lower():
                        op = "lt"
                    return self._on_result(f, site, op, 0), st + m.end() + v.end()
                if v:
                    return self._on_result(f, site, "eq", _int(v.group(2))), st + m.end() + v.end()
                r = self._relation(rest) if re.search(r"(?:return\s+value|result)\s+(?:of|from)", m.group(0), re.I) else None
                if r:
                    return self._on_result(f, site, r[0], r[1]), st + m.end() + r[2]
                return None
        # an argument register, only where a branch of the function tests that argument itself
        m = re.match(r"(?:the\s+)?(?:(?:input|argument|value|pointer|index|integer|length|size|count|first|second|third|"
                     r"argument\s+count|parameter|passed)\s+){0,3}(?:in\s+)?\(?(" + _REGS + r")\)?\s+", s, re.I)
        argc = None if m else re.match(r"(?:the\s+)?(?:argument\s+count|number\s+of\s+arguments|argc)"
                                       r"(?:\s+\((?:edi|rdi)\))?\s+", s, re.I)
        if m or argc:
            reg = _ARG.get(m.group(1).lower(), m.group(1).lower()) if m else ("rcx" if sx.win64(self.b) else "rdi")
            r = self._relation(s[(m or argc).end():])
            if r is None:
                return None
            y = S(reg + "0")
            tested = {(a, sg) for a, _, sg in self._branch_atoms(f) if a in (y, sx.trunc(y, 32), sx.trunc(y, 8))}
            # a named register keeps its width: a test of edi says nothing certain about rdi. argc is an int
            w = (64 if re.fullmatch(r"r[a-ds][xip]|r[89]", m.group(1), re.I) else 32) if m else None
            if not tested or w and any((a.w == 64) != (w == 64) for a, _ in tested):
                return None
            ps = []
            for a, sg in tested:
                for sign in ([sg] if sg is not None else [True, False]):
                    ps.append(_said(r[0], a, r[1], sign))
            return ps, st + (m or argc).end() + r[2]
        # "the elapsed time is less than the threshold", "returns 1 if greater": the number the claim gives
        # before it ("against a threshold of 100000000")
        m = re.match(r"(?:the\s+)?(?:[\w()'-]+\s+){0,9}?(?:is\s+)?(?:(less|below|under|within|lower|shorter|smaller)|"
                     r"(greater|above|over|longer|larger|exceed(?:s|ed)?|more))\b(?:\s+than)?\s*"
                     r"(?:(?:the|this|that)\s+(?:threshold|limit|constant|value|bound)\b|it\b|(?=[,;.]|$|otherwise|and\b))", s, re.I)
        if m and before is not None and not re.search(r"\b(?:any|all|both|either|each|every|not|or)\b", m.group(0), re.I):
            ks = {_int(x) for x in re.findall(r"(?:threshold|limit|against|with|to)\s+(?:of\s+|a\s+|the\s+|constant\s+|threshold\s+)*"
                                              r"\(?(0x[0-9a-fA-F]+|\d[\d,]*\d|\d)", before)}
            if len(ks) == 1:
                k = ks.pop()
                ys = {(a, sg) for a, c, sg in self._branch_atoms(f) if sg is not None
                      for w in (k - 1, k) if c == w & sx.mask(a.w)}
                if len({a for a, _ in ys}) == 1:
                    # at the threshold itself the words are loose: each side is taken strictly
                    op, no = ("lt", "gt") if m.group(1) else ("gt", "lt")
                    return [(_said(op, a, k, sg), _said(no, a, k, sg)) for a, sg in ys], st + m.end()
        # "the elapsed time is below 0x5f5e100", "it exceeds the threshold of 63": the one operand the
        # function compares with that constant. A register that is no argument is read the same way.
        m = re.match(r"(?:the\s+)?(?:[\w()'-]+\s+){1,9}?(?=(?:is|are|exceeds?|equals|falls?|<|>|=)\b|[<>=!≤≥])", s, re.I)
        if m and not re.search(r"\b(?:sub_|any|all|both|either|each|every|not)\b", m.group(0), re.I):
            r = self._relation(s[m.end():], within=True)
            if r and r[1] not in (0, -1):
                k = r[1]
                atoms = self._branch_atoms(f)
                ys = {(a, sg) for a, c, sg in atoms for w in (k - 1, k, k + 1)
                      if c == w & sx.mask(a.w) and (sg is not None or w == k)}
                if len({a for a, _ in ys}) == 1:
                    return [_said(r[0], a, k, sg if sg is not None else True) for a, sg in ys], st + m.end() + r[2]
        return None

    @staticmethod
    def _relation(s: str, within: bool = False) -> tuple[str, int, int] | None:
        """(relation, number, end) of "is greater than 9", "is zero", "is 1 or less"."""
        m = re.match(r"\s*is\s+" + _N + r"\s+or\s+(less|fewer|below|more|greater|above|higher)\b", s, re.I)
        if m:
            return ("le" if m.group(2).lower() in ("less", "fewer", "below") else "ge"), _int(m.group(1)), m.end()
        for rx, op in _ZERO:
            m = re.match(r"\s*(?:" + rx + r")", s, re.I)
            if m:
                return op, 0, m.end()
        for rx, op, _ in _REL:
            m = re.match(r"\s*(?:" + rx + r")(?:the\s+)?(?:(?:constant|threshold|limit|value)\s+(?:of\s+)?)?\(?" + _N
                         + r"(?![\w%])", s, re.I)
            if m:
                return op, _int(m.group(1)), m.end()
            m0 = re.match(r"\s*(?:" + rx + r")(?:zero|null)\b", s, re.I)
            if m0:
                return op, 0, m0.end()
        return None

    # ------------------------------------------------------------------ consequences
    CONS = [
        ("ret", re.compile(r"\breturn(?:s|ing)?\s+(?:a\s+)?(?:the\s+(?:value|constant)\s+)?(?:" + _N
                           + r"(?![\w%]|\s*(?:bytes?|\*|\+))|(true|false|zero|null|NULL)\b)(?:\s*\((?:true|false|0x[0-9a-fA-F]+|-?\d+|"
                             r"all\s+ones)\))?", re.I)),
        ("call", re.compile(r"\b(?:calls?|calling|invokes?|invoking|goes\s+on\s+to\s+call)\s+(sub_[0-9a-fA-F]+|\w+@plt)"
                            r"(?:\s+at\s+0x[0-9a-fA-F]+)?", re.I)),
        ("jump", re.compile(r"\b(?:jumps?|jumping|branch(?:es|ing)?|goes|skips?|control\s+(?:goes|passes))\s+to\s+"
                            r"(?:address\s+|the\s+block\s+at\s+)?(0x[0-9a-fA-F]+)\b", re.I)),
        ("exit", re.compile(r"\b(?:exits?|exiting|terminat(?:es|ing)|aborts?|aborting)\b(?:\s+(?:the\s+)?(?:process|program|"
                            r"immediately))?(?!\s+(?:with|status|code|path|early|the\s+(?:loop|function)))(?!\s+or\b)(?:\s+at\s+0x[0-9a-fA-F]+)?", re.I)),
        ("status", re.compile(r"\b(?:exits?|exiting|terminat(?:es|ing))\s+(?:the\s+(?:process|program)\s+)?with\s+(?:a\s+)?"
                              r"(?:exit\s+)?(?:status|code)(?:\s+code)?\s+(?:of\s+)?" + _N + r"(?:\s+at\s+0x[0-9a-fA-F]+)?", re.I)),
        ("print", re.compile(r"\b(?:prints?|printing|displays?|outputs?)\s+(?:the\s+(?:string|message)\s+)?[\"'“‘]([^\"'”’]{3,80})[\"'”’](?:\s+at\s+0x[0-9a-fA-F]+)?", re.I)),
    ]
    OTHER = re.compile(r"(?:,\s*)?(?:\b(?:and|or|but)\s+)?(?:\breturn(?:s|ing)\s+)?" + _N + r"(?:\s*\(\w+\))?\s+otherwise\b|"
                       r"(?:,\s*)?(?:\b(?:and|or|but)\s+)?(?:\breturn(?:s|ing)\s+)?\b(true|false|zero|null)(?:\s*\(\w+\))?\s+otherwise\b", re.I)

    def _consequence(self, kind: str, m: re.Match):
        """path, env -> True, False, or None when the path cannot say."""
        if kind == "ret":
            w = (m.group(2) or "").lower()
            return self._returns_value(w or _int(m.group(1)))
        if kind == "call":
            nm = m.group(1).split("@")[0]
            t = int(nm[4:], 16) if nm.lower().startswith("sub_") else None
            hit = (lambda p: any((c.target == t) if t is not None else ((c.name or "").split("@")[0] == nm) for c in p.calls))
        elif kind == "jump":
            a = int(m.group(1), 16)
            hit = (lambda p: a in p.trace)
        elif kind == "status":
            v = _int(m.group(1)) & 0xffffffff

            def hit(p):
                codes = [sx.trunc(c.args[0], 32).const for c in p.calls if (c.name or "").split("@")[0] in STATUS]
                return True if v in codes else None if None in codes or self._leaves(p.calls) else False
        elif kind == "exit":
            def hit(p):
                return True if any((c.name or "").split("@")[0] in EXITS for c in p.calls) else \
                    None if self._leaves(p.calls) else False
        else:
            want = " ".join(m.group(1).split()).rstrip(" .:")
            if not want:
                return None

            def hit(p):
                got = None if self._prints_inside(p.calls) else False
                for c in p.calls:
                    texts = self._printed(c)
                    if any(t is not None and " ".join(t.split()).startswith(want) for t in texts):
                        return True
                    if None in texts or any(t and want.startswith(" ".join(t.split())) for t in texts) or any(want in " ".join((self._text(a) or "").split()) for a in c.args[:6]):
                        got = None  # text not shown here, or handed to a call (strcmp, "%p") that may not print it
                return got

        def f(p, e):
            h = hit(p)
            if h or h is None:
                return h
            return False if p.end in ("ret", "exit") else None
        return f

    @staticmethod
    def _returns_value(v):
        def f(p, e):
            if p.end == "exit":
                return False
            if p.end != "ret" or p.ret is None or p.ret.opaque or p.ret.has(S("rax0")):
                return None
            r = sx.ev(p.ret, e)
            lo, d, hi = (r & 0xff) != 0, (r & 0xffffffff) != 0, r >> 32
            if isinstance(v, int):  # as an int or as 64 bits; where the two disagree the width is unknown
                same = (r & 0xffffffff) == (v & 0xffffffff)
                return None if same and r not in (v & 0xffffffff, v & sx.mask(64)) else same
            if not d and hi:
                return None
            if v in ("zero", "null"):
                return not d
            return None if lo != d else d == (v == "true")
        return f

    def _subject(self, task: dict, text: str, pos: int):
        """The function whose branch a condition at pos is: the last one named before it that is not there
        as a callee ("sub_157b calls sub_156d only if ..." is about sub_157b), unless "which" hands the
        clause to the callee."""
        names = [m for m in re.finditer(r"\bsub_[0-9a-fA-F]+\b", text[:pos])]
        while names:
            m = names[-1]
            lead = text[:m.start()]
            callee = re.search(r"(?:\b(?:calls?|calling|invok(?:es?|ing)|via|from|by|to|and|then|or)|,)\s*$", lead, re.I) \
                and re.search(r"\b(?:calls?|calling|invok(?:es?|ing)|via|from|by|to)\b", lead[max(0, len(lead) - 90):], re.I)
            if not callee or re.search(r"\bwhich\b|\b" + m.group(0) + r"\)?\s+(?:returns|exits)", text[m.start():pos]):
                break
            names.pop()
        if names:
            return self.func(names[-1].group(0)[4:])
        sc = self.scope({**task}, "") or []
        return sc[0] if len(sc) == 1 else None

    # ------------------------------------------------------------------ the two together
    def _table(self, f, pred: X, cons, kind: str, only_if: bool = False) -> tuple[int, int, int, bool, list[int]]:
        """Samples with (condition, consequence) both, condition only, consequence only; whether every path
        the condition allows could be read; the addresses where the consequence happened without it."""
        both = only = other = 0
        sure, at = True, []
        for p in self.paths(f):
            got = 0
            # the claim's own constant is sampled too, and with it any compare the returned value makes
            # (setg): inputs drawn around 1000 alone never show that "only if over 2000" is wrong
            inner: set = set()
            if p.ret is not None:
                _atoms(p.ret, inner)
            splits = [[]] + [[_rel(op, y, k, bool(sg))] for y, k, sg in sorted(inner, key=str)[:3] for op in ("gt", "le")]
            sides = [sx.envs(16, [*p.cond, *q, x]) for q in splits for x in (pred, sx.lnot(pred))] + [sx.envs(48, p.cond)]
            # a returned value read from memory or from a call, when neither the claim's condition nor the
            # path's says what it is: its samples are guesses, and do not prove that the claim holds
            free = kind == "ret" and p.ret is not None and _sources(p.ret) - _sources(pred, *p.cond)
            for e in itertools.chain(*sides):
                got += 1
                c, q = bool(sx.ev(pred, e)), cons(p, e)
                q = None if free and c and q else q
                if q is None:
                    sure = sure and not c and not only_if  # "only if" is about the other side too
                elif c and q:
                    both += 1
                elif c:
                    only += 1
                elif q:
                    other += 1
                    at.append(p.addr)
            if not got:  # no input found for this path: what it does is unknown
                sure = False
        return both, only, other, sure, sorted(set(at))

    def _decide(self, f, preds: list[X], cons, kind: str, only_if: bool = False) -> tuple[str | None, list[int]]:
        res, addrs = set(), []
        for pr in dict.fromkeys(preds):
            both, only, other, sure, at = self._table(f, pr, cons, kind, only_if)
            if not both + only:
                return None, []  # never true: a reading of the condition this function does not have
            if both and not only and sure and not (only_if and other):
                res.add("held")
            elif only and not both and sure and (other or kind == "exit" and self._closed(f)):
                res.add("refuted")
                addrs = at or addrs
            else:
                return None, []
        return (res.pop() if len(res) == 1 else None), addrs

    def _closed(self, f) -> bool:
        """No call in f leads anywhere that could exit."""
        return not any((c.name or "").split("@")[0] in EXITS for c in self.calls([f])) and not self._leaves(self.calls([f]))

    def _leaves(self, calls, depth: int = 3) -> bool:
        """Whether a call other than a plain exit may end the program: one of unknown target, or into code
        of this binary (whatever its symbol is called) that does or could, up to a few levels down."""
        for c in calls:
            nm, t = (c.name or "").split("@")[0], c.target
            if nm in EXITS and depth == 3:
                continue
            if nm in MAY_EXIT or t is None and not nm:
                return True
            sec = self.b.section_for(t) if t is not None and t not in self.ex._plt else None
            if sec is None or not sec.exec:
                continue  # an import
            f = self.func(t)
            if f is None or f.lo != t or not depth or any(p.end != "ret" for p in self.paths(f)) or not self.paths(f) or \
                    self._leaves(self.calls([f]), depth - 1):
                return True
        return False

    def _text(self, a: X) -> str | None:
        from .claimcheck2 import _cstr
        t = _cstr(self.b, a.const)[0] if a.const is not None and self.is_addr(a.const) else None
        return t if isinstance(t, str) else None

    def _printed(self, c) -> list[str | None]:
        """The texts an output call writes, None for one that cannot be read; [] for any other call. A
        formatted call's argument counts only under a plain %s: "%p" prints an address."""
        nm, args = (c.name or "").split("@")[0], c.args[:6]
        if nm in PRINTS:
            out = [self._text(args[i]) if i < len(args) else None for i in PRINTS[nm]] or [None]
            n = {"write": lambda: args[2].const, "fwrite": lambda: None if None in (args[1].const, args[2].const)
                 else args[1].const * args[2].const}.get(nm)
            if n is not None:
                size = n() if len(args) > 2 else None
                out = [t[:size] if t is not None and size is not None else None for t in out]
            return out
        if nm not in FORMATS:
            return [None] if _WRITES.search(nm) else []  # putchar, vprintf, a stream: output, not read here
        at = FORMATS[nm]
        fmt = self._text(args[at]) if at < len(args) else None
        if fmt is None:
            return [None]
        out, bare = [fmt], _DIRECTIVE.sub("", fmt)
        if "%" in bare:
            return [fmt, None]  # "%*d", "%2$s": which argument goes where is not read
        i = at
        for m in _DIRECTIVE.finditer(fmt):
            if m.group(2) is None:
                continue
            i += 1
            if None not in out:
                out.append(None)  # the line as a whole is not rendered ("%c%c", "%s%s")
            if m.group(2) == "s":
                out.append(self._text(args[i]) if i < len(args) and not m.group(1) else None)
        return out

    def _prints_inside(self, calls, depth: int = 3) -> bool:
        """Whether a call into code of this binary, or one of unknown target, may print: what a helper
        prints is not among its caller's arguments."""
        for c in calls:
            nm, t = (c.name or "").split("@")[0], c.target
            sec = self.b.section_for(t) if t is not None and t not in self.ex._plt else None
            if sec is None or not sec.exec:
                if t is None and not nm or depth < 3 and (nm in PRINTS or _WRITES.search(nm) or nm in MAY_EXIT):
                    return True
                continue  # an import; the caller reads the arguments of its own prints
            f = self.func(t)
            if f is None or f.lo != t or not depth or not self.paths(f) or \
                    any(p.end not in ("ret", "exit") for p in self.paths(f)) or \
                    self._prints_inside(self.calls([f]), depth - 1):
                return True
        return False

    def _cond(self, text: str, task: dict) -> list:
        from .claimcheck import Fact
        out, last = [], None  # last: (function, predicates, negated) of the condition before, for "otherwise", "if not"
        if self.b.bitness != 64:
            return out

        quiet = re.sub(r"\"[^\"]*\"|'[^']{3,}'", lambda q: "x" * len(q.group(0)), text)  # "usage: x" is no clause break

        def add(f, preds, neg, kind, m, off, span, words, only_if=False):
            cons = self._consequence(kind, m)
            if cons is None:
                return
            ps = [(p[1] if neg else p[0]) if isinstance(p, tuple) else sx.lnot(p) if neg else p for p in preds]
            res, at = self._decide(f, ps, cons, kind, only_if)
            if res is None:
                return
            said = " ".join(words.split())
            found = (f"in {f.name} this happens on every path where that condition holds" if res == "held" else
                     f"in {f.name} this never happens where that condition holds" +
                     ("; it happens where the condition does not hold: the claim has it reversed" if at else
                      ": it calls nothing that exits"))
            out.append(Fact("cond", res, said, found, at[:4], span, neg_ok=True))

        for m in _IF.finditer(text):
            start = max([0] + [b.end() for b in _BREAK.finditer(quiet, 0, m.start())])
            f = self._subject(task, text, m.start())
            if f is None or not self.paths(f):
                last = None
                continue
            ref = m.group(2).lower()
            if ref:
                if last is None:
                    continue
                f, preds, neg = last[0], last[1], last[2] != (ref == "not")
                end = m.end()
            else:
                try:
                    got = self._predicates(f, text[m.end():], text[:m.start()])
                except _OutOfRange:
                    got = None
                if got is None:
                    last = None
                    continue
                preds, n = got
                end, neg = m.end() + n, m.group(1).lower() == "unless"
            last = (f, preds, neg)
            only_if = m.group(1).lower().startswith("only")
            # the consequence before: "returns 1 if ..."
            pre = text[start:m.start()]
            best = None
            for kind, rx in self.CONS:
                for c in rx.finditer(pre):
                    if best is None or c.end() > best[1].end():
                        best = (kind, c)
            tail = text[end:]
            if _MORE.match(tail):  # "if edi is over 1000 or zero": only its first half was read
                last = None
                continue
            before = best is not None and len(pre) - best[1].end() <= 45 and not _NEG.search(pre[:best[1].start()]) and \
                not re.search(r"\b(?:and|or|then|which|that|before)\b", pre[best[1].end():]) and \
                not _NEG.search(pre[best[1].end():]) and \
                not re.search(r"\b(?:or|either)\b[^,;]*$", pre[:best[1].start()], re.I)
            if before:
                add(f, preds, neg, best[0], best[1], start, (start + best[1].start(), end), text[start + best[1].start():end], only_if)
            # the consequence after: "if ..., it exits"
            else:
                a = re.match(r"\s*(?:\([^)]{0,60}\)\s*)?,?\s*(?:then\s+)?(?:it\s+|the\s+function\s+|sub_[0-9a-fA-F]+\s+|control\s+)?", tail)
                if a:
                    for kind, rx in self.CONS:
                        c = rx.match(tail, a.end())
                        if c and re.match(r"\s*,?\s*or\b", tail[c.end():]):
                            break  # "returns 0 or 1": one of several outcomes, not read
                        if c:
                            add(f, preds, neg, kind, c, end, (m.start(), end + c.end()), text[m.start():end + c.end()], only_if)
                            break
            # "..., 0 otherwise" and "; otherwise it calls sub_X"
            o = self.OTHER.match(tail) or self.OTHER.match(tail, re.match(r"\s*(?:\([^)]{0,60}\))?\s*", tail).end())
            if o and before and best[0] == "ret":
                w = o.group(2)
                add(f, preds, not neg, "ret", re.match(r"(?:(-?\s?0x[0-9a-fA-F]+|-?\s?\d[\d,]*)|(\w+))", w or o.group(1).strip()),
                    end, (end + o.start(), end + o.end()), "returns " + (w or o.group(1).strip()) + " otherwise")
                continue
            o = re.search(r"\botherwise\b,?\s*(?:it\s+|the\s+function\s+)?", tail)
            if o and not _IF.search(tail, 0, o.start()):
                for kind, rx in self.CONS:
                    c = rx.match(tail, o.end())
                    if c and re.match(r"\s*,?\s*or\b", tail[c.end():]):
                        break
                    if c:
                        add(f, preds, not neg, kind, c, end, (end + o.start(), end + c.end()), tail[o.start():c.end()])
                        break
        return out
