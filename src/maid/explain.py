"""The model explains what code computed: each option from the command line to its effect, and the whole program.

Two experiments, both off (`--option-paths on`, `--program-report on`; `maid explain` does it to a finished
run). spec.py says in conditions and calls what an option changes; someone who must rewrite the program wants
it in words. The model gets one small job at a time, one option or one part of the program, and reads only
records code made: the option's path (`option.path`), the contracts of the functions on it, the behaviour
lines, and notes review marked sure.

Nothing here changes a claim of the run: it comes after the analysis and after spec.py, and is kept in a table
of its own. A sentence is shown when it passes

1. the validator every claim passes, with exact quotes from the records it cites, held to the rules for a
   claim about behaviour whatever kind the model calls it; a guess (a hypothesis) is not shown;
2. for an option, two checks of its own: the claim names the option and cites its path, and a line that runs
   only without the option is told as that, or as what the option stops;
3. the judge, asked about the records the writer read, with every line the sentence cites in view: how sure it
   is that every part is right must reach KEEP, the bar for a claim marked sure (unsure.py). A judge that
   should give a score and does not passes nothing. One that never gives any (a hosted model) says yes or no.

What fails is kept in the table with its score and the reason, and counted in the report, not shown.
"""

from __future__ import annotations

import json
import re
import sqlite3
import time
from collections import Counter, deque
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from typing import Any

from . import bottomup, codejudge, libsigs
from .agent import TaskContext, run_agent
from .binary import escape
from .db import connect, from_db, get_meta, set_meta, tx
from .evidence import EvidenceStore
from .limits import TOKENS_PER_CLAIM, load as load_limits
from .llm import ModelError, ModelUnavailable, fit_evidence, usage_of
from .outside import PURE, Option, Row
from .spec import shorter
from .unsure import SURE
from .validator import Validator, Verdict, norm

VERSION = "1"
KEEP = SURE
PATH, PART = "option.path", "program.part"
SECONDS = 3600.0  # for both; what is left over is counted
RECORD = 3800  # characters: a record is shown to the writer up to 4,000
MAX_OPTIONS, MAX_STEPS = 60, 8
CONTRACTS = 3  # contracts shown beside an option's path
SPELLINGS = 6  # of one option, in its record and its task
# How an option may be spelled where the task names it: outside the fence around the sample's own text.
_NAME = re.compile(r"""--?[^\s"'`<>\\\x00-\x20\x7f-\U0010ffff]{1,60}|the word "[\w-]{1,60}(?:\.\.\.)?\"""", re.A)

SCHEMA = """CREATE TABLE IF NOT EXISTS explained(
    part TEXT NOT NULL CHECK(part IN ('option', 'program')),
    n INTEGER NOT NULL,
    title TEXT NOT NULL,
    ev TEXT NOT NULL,
    detail TEXT NOT NULL,
    PRIMARY KEY(part, n)
)"""

READING = ("The records were computed from the code, not read by a model: argN is a function's Nth argument, dword[a] the 4 "
           "bytes at address a, f(x) the result of that call, and \"only when\" lists conditions that must hold. ")
OPTION_CARD = (
    "Explain the command-line option {who} for someone who must write a program that behaves the same. Say what giving it "
    "changes in what the program reads, does, writes, prints or returns: follow the option.path record from where the "
    "option is read, through the variable it sets, to the lines that depend on that variable. " + READING +
    "\"with {first}\" marks what runs only if the option was given, \"not with {first}\" what runs only if it was not: say "
    "of such a line what {first} stops, or what happens without {first}. \"changed by {first}\" marks a call that runs either "
    "way and is given another value with it. Name the option in every claim, cite the option.path line each claim rests on, and leave out what the lines do not show. "
    "The help text says what is meant; to say that something is printed, written or opened, cite the call line too.")
PART_CARD = ("Explain one part of this program for someone who must write a program that behaves the same: {ask} " + READING +
             "Say it in the order it happens, with the exact texts, numbers and conditions the records give. Leave out "
             "what they do not show.")


@dataclass
class Job:
    part: str  # "option" or "program"
    title: str
    card: str
    evidence: list[str]  # the record the job is about last: the last ones are the first to get room in the prompt
    names: list[str] = field(default_factory=list)  # the option's spellings
    most: int = 5  # claims


class _NoTools:
    plain = False


class Check:
    """The validator, holding a claim of any kind to the rules for one about behaviour."""

    def __init__(self, v: Validator):
        self.v = v

    def check(self, claim: object) -> Verdict:
        got = self.v.check(claim)
        if got.ok and got.claim["kind"] not in ("behavior", "hypothesis"):
            strict = self.v.check({**got.claim, "kind": "behavior"})
            if not strict.ok:
                return strict
            if strict.claim["kind"] == "hypothesis":
                got.claim["kind"] = "hypothesis"
        return got


# A claim's own words are read with its quotes taken out and the option written as GIVEN.
GIVEN = "\x01"
_KIND = r"(?:\s+(?:option|flag|switch|argument|word|command|subcommand|mode))?"
_BE = r"(?:is|was|are|were|be|has\s+been|have\s+been|had\s+been)"
_ABSENT = re.compile(  # the option was not given
    rf"(?i)\b(?:without|unless|omitting|lacking|no|neither|(?:in\s+the\s+)?absence\s+of|not\s+(?:giving|using|passing|setting|given|passed|with))\s+"
    rf"(?:(?:the|an?|any|giving|using|passing|setting|command[- ]line|long|short)\s+)*(?:(?:option|flag|switch|argument|word|command|subcommand|mode)\s+)?{GIVEN}"
    rf"|{GIVEN}{_KIND}\s+(?:{_BE}\s*(?:n't|not|never|absent|omitted|missing|left\s+out|unset|off)\b|not\s+(?:given|set|used|passed|present|specified))")
_ELSE = re.compile(r"(?i)\b(?:otherwise|by\s+default|normally)\b")  # the same, in a clause that does not name the option
_STOPS = re.compile(  # what is said not to happen
    r"(?i)\b(?:do(?:es)?|did|will|would|is|are|was|were|be|can|could)\s*(?:n't|not|never|no\s+longer)\b|\b(?:cannot|never|no\s+longer)\b|"
    r"\b(?:suppress(?:es|ing)?|disabl(?:es?|ing)|prevent(?:s|ing)?|skip(?:s|ping)?|omit(?:s|ting)?|avoid(?:s|ing)?|silenc(?:es|ing)|bypass(?:es|ing)?|"
    r"inhibit(?:s|ing)?|stop(?:s|ping)?|hid(?:es?|ing))\b|\b(?:turn|switch)(?:s|es|ing)?\s+off\b|\bleav(?:es?|ing)\s+out\b|"
    r"\b(?:is|are|was|were|be|being|been|gets?)\s+(?:\w+ly\s+)?(?:suppressed|disabled|prevented|skipped|omitted|avoided|silenced|bypassed|inhibited|"
    r"stopped|hidden|dropped|left\s+out|turned\s+off|switched\s+off)\b")
_ASIDE = re.compile(rf"(?i)\b(?:when|if|while|until|because|since|after|before|once|where|which|that|who|whose|as\s+long\s+as|instead\s+of|rather\s+than)\b"
                    rf"(?:(?!{GIVEN})[^,.;:])*(?=[,.;:]|$)")
_HOW = re.compile(r"0x[0-9a-f]+: (not with|with|depends on) ")


def _spelled(names: list[str]) -> re.Pattern:
    """An option as a sentence may write it: --file= is also --file and --file=NAME, a word may stand in quotes."""
    dashed, words = [], []
    for n in sorted(names, key=len, reverse=True):
        if n.startswith("-"):
            some = n.endswith("...")
            n = n.removesuffix("...")
            dashed.append(re.escape(n.rstrip("=") or n) + (r"[\w-]*(?:\.\.\.)?" if some else "") + (r"(?:=(?:<[^<>]*>|[\w.-]*\w)?)?" if n.endswith("=") else ""))
        else:
            words.append(re.escape(n.split('"')[1].removesuffix("...")))
    said = [rf"(?<![\w-])(?:{'|'.join(dashed)})(?![\w-])"] if dashed else []
    if words:
        w, kind = "|".join(words), "word|command|subcommand|mode|action|argument|option|keyword"
        said += [rf"\b(?:{kind})\s+[\"'`]?(?:{w})[\"'`]?(?![\w-])", rf"(?<![(\w,])(?<!, )[\"'`](?:{w})[\"'`]", rf"(?<![\w-])(?:{w})(?=\s+(?:{kind})\b)"]
    return re.compile("|".join(said))


def quoted(text: str, quote: str) -> list[str]:
    """The lines of a record a quote touches, wherever it stands in it. The validator reads line breaks as spaces, so a
    quote can run over several."""
    rows = [(norm(ln), ln) for ln in text.splitlines() if ln.strip()]
    whole, want, at, out = " ".join(r for r, _ in rows), norm(quote), 0, []
    spans = [(m.start(), m.start() + len(want)) for m in re.finditer(f"(?={re.escape(want)})", whole)] if want else []
    for r, ln in rows:
        if any(lo < at + len(r) and at < hi for lo, hi in spans):
            out.append(ln)
        at += len(r) + 1
    return out


class OptionCheck(Check):
    """And for an option, the two mistakes code can see in a claim about its path."""

    def __init__(self, v: Validator, ev: str, names: list[str]):
        super().__init__(v)
        self.ev, self.names, self.spelled = ev, names, _spelled(names)

    def check(self, claim: object) -> Verdict:
        got = super().check(claim)
        if got.ok and (why := self._wrong(got.claim)):
            return Verdict(False, got.claim, [why])
        return got

    def _cited(self, c: dict) -> tuple[bool, set[str]]:
        """Whether the claim cites the option's path, and how the lines it cites hang on the option. A line of another
        record at an address on the path hangs on it in the same way."""
        rec, on, how = self.v.store.get(self.ev), False, set()
        far = {int(a): h for a, h in (rec["result"] or {}).get("how", {}).items()} if isinstance(rec["result"], dict) else {}
        for ci in c["cites"]:
            of = self.v.store.get(ci["ev"])
            for ln in quoted(of["text"], ci["quote"]):
                if ci["ev"] == self.ev:
                    on = True
                    how |= {m[1]} if (m := _HOW.match(ln)) else set()
                elif m := re.match(r"(0x[0-9a-f]+): ", ln):
                    how |= {far[int(m[1], 16)]} & {"with", "not with", "depends on"} if int(m[1], 16) in far else set()
        return on, how

    def _wrong(self, c: dict) -> str | None:
        first = self.names[0]
        own = self.spelled.sub(GIVEN, c["claim"])
        own = re.sub(rf"[\"'`]{GIVEN}[\"'`]", GIVEN, own)
        own = re.sub(r'"(?:[^"\\]|\\.)*"|`[^`]*`', '""', own)
        if GIVEN not in own:
            return f"name the option ({first}) in the claim"
        on, how = self._cited(c)
        if not on:
            return f"cite the line of {self.ev} (the option's path) that the claim rests on"
        absent = bool(_ABSENT.search(own)) or any(_ELSE.search(x) and GIVEN not in x for x in re.split(r"[,.;:]| and | but ", own))
        if "not with" in how and not absent:
            main = _ASIDE.sub(" ", own)  # "when no line is left" says nothing of the option
            if not any(GIVEN in x and _STOPS.search(x) for x in re.split(r"[.;]", main)):
                return (f"a line cited runs only when {first} was NOT given (\"not with {first}\"): say what the program does without {first}, "
                        f"or what {first} stops; cite the whole line if you meant another one")
        if absent and how == {"with"}:
            return f"the lines cited run only when {first} was given, and the claim is about what happens without it"
        return None


# ---------------------------------------------------------------- the records
def _fit(head: list[str], groups: list[tuple[str, list[str]]], room: int = RECORD) -> str:
    """head, then each group under its title, every group cut to the share of the room it needs."""
    groups = [(t, ls) for t, ls in groups if ls]
    out, left = list(head), room - sum(len(x) + 1 for x in head)
    for i, (title, lines) in enumerate(groups):
        share, used, k = left // (len(groups) - i), len(title) + 3, 0
        for ln in lines:
            if used + len(ln) + 1 > share:
                break
            used, k = used + len(ln) + 1, k + 1
        out += [f"; {title}", *lines[:k]] + ([f"; and {len(lines) - k} more"] if k < len(lines) else [])
        left -= used + 14
    return "\n".join(out)


class Maker:
    """Writes the records and the list of jobs."""

    def __init__(self, con: sqlite3.Connection, b, described: tuple, sure: dict[int, list[str]] | None = None):
        self.b, self.sure = b, sure or {}
        self.store = EvidenceStore(con, b.sha256)
        self.p, cs, self.out = described
        self.cs = {c.lo: c for c in cs if c.lines}
        self.named = {c.name: c for c in self.cs.values()}
        self.contract = {from_db(r["addr"]): r["ev"] for r in con.execute("SELECT addr, ev FROM specs WHERE kind = 'func'")}
        self.calls: dict[int, list[int]] = {}
        self.plt: dict[str, str] = {}  # an import's plain name -> as the disassembly writes it
        for c in self.cs.values():
            to = []
            for s, _ in (c.words.x.calls if c.words is not None else ()):
                g = self.p.own(s.target)
                if g is not None and g.lo in self.cs:
                    to.append(g.lo)
                elif s.name and "@" in s.name:
                    self.plt.setdefault(libsigs.bare(s.name), s.name)
            self.calls[c.lo] = list(dict.fromkeys(to))
        self.main = bottomup.main_of(b)
        self.above: dict[int, int] = {}  # function -> the one it is first reached from, walking from main
        self.order: list[int] = []
        todo = deque([self.main] if self.main in self.cs else [])
        while todo:
            lo = todo.popleft()
            if lo in self.order:
                continue
            self.order.append(lo)
            for g in self.calls[lo]:
                if g not in self.above and g != self.main:
                    self.above[g] = lo
                    todo.append(g)

    def _lib(self, text: str) -> str:
        return re.sub(r"\bcall (\w+)\(", lambda m: f"call {self.plt.get(m[1], m[1])}(", text)

    def fit(self, x: Option) -> list[str]:
        """The option's spellings a task may name: none that is several words, or that speaks to a judge."""
        return [n for n in x.names if _NAME.fullmatch(n) and not codejudge.addressed([f"<{re.sub('[-=._:]+', ' ', n)}>"])]

    def _row(self, r: Row, lead: str = "") -> str:
        return shorter(self._lib(f"{r.at:#x}: {lead}{r.text}{r.when}"), 420) + f" [in {r.func}]"

    def _way(self, lo: int) -> str:
        way = [lo]
        while way[-1] in self.above and len(way) < 12:
            way.append(self.above[way[-1]])
        return " -> ".join(self.cs[x].name for x in reversed(way)) if way[-1] == self.main and len(way) > 1 else ""

    def _on_path(self, rows: list[Row]) -> list[int]:
        """The functions an option's lines are in or call, the most mentioned first; main last, its contract is long."""
        n: Counter = Counter()
        for r in rows:
            for name in [r.func, *re.findall(r"\bcall (\w+)\(", r.text)]:
                if name in self.named:
                    n[self.named[name].lo] += 1
        return sorted(n, key=lambda lo: (lo == self.main, -n[lo], lo))

    def option(self, x: Option) -> Job | None:
        does, later, names = sorted(x.does, key=lambda r: r.rank), sorted(x.decides, key=lambda r: r.rank), self.fit(x)
        if not names or not does and not later:
            return None
        who, first = ", ".join(names[:SPELLINGS]) + (f" and {len(names) - SPELLINGS} more spellings" if len(names) > SPELLINGS else ""), names[0]
        who += f" (takes {x.value})" if x.value else ""
        on = self._on_path(does + later)
        ways = [w for lo in on[:8] if (w := self._way(lo))]
        text = _fit([f"; the path of option {who} through the code"], [
            ("what the help text says about it", [f'{r.at:#x}: help for {first}: "{escape(r.text.strip()[:240])}"' for r in {r.text: r for r in x.help}.values()][:4]),
            ("what the program does on reading it", [self._row(r, f"{first}: ") for r in does[:24]]),
            ("what depends on it later", [self._row(r, r.how.format(first) + ": ") for r in later[:30]]),
            ("how main gets to the functions named", [f"; {w}" for w in ways])])
        how: dict[int, str] = {}  # how the code at an address hangs on the option, for a claim that cites it in another record
        for r in later:
            h = m[1] if (m := re.match(r"(not with|with|depends on) ", r.how)) else ""
            how[r.at] = h if how.get(r.at, h) == h else "depends on"
        ev = self.store.put(PATH, VERSION, {"option": first}, text, {"names": names, "functions": on[:12], "how": {str(a): h for a, h in how.items()}})
        contracts = [self.contract[lo] for lo in on if lo in self.contract and lo != self.main][:CONTRACTS]
        return Job("option", who, OPTION_CARD.format(who=who, first=first), [*reversed(contracts), ev], names, 4)

    def _part(self, name: str, groups: list[tuple[str, list[str]]]) -> str | None:
        text = _fit([f"; {name}"], groups)
        return self.store.put(PART, VERSION, {"part": name}, text, {}) if text.count("\n") else None

    def _group(self, *titles: str) -> list[tuple[str, list[str]]]:
        got = {t: ls for t, ls in self.out.groups}
        return [(t.lower(), [shorter(self._lib(x), 420) for x in got[t]]) for t in titles if t in got]

    def _calls_of(self, lo: int) -> list[str]:
        """What a function calls, in the order of its code, without the calls that only compute."""
        w, out = self.cs[lo].words, []
        told = {r.at for x in self.out.options for r in x.does} if lo == self.main else set()  # each option has its own part
        for f in sorted(self.cs[lo].facts, key=lambda f: f.at) if w is not None else ():
            if f.kind == "call" and f.site is not None and f.at not in told and libsigs.bare(f.site.name or "") not in PURE:
                when = w.when(f.conds)
                w.name([f.text, when])
                out.append(shorter(self._lib(f"{f.at:#x}: {w.fill(f.text)}{w.fill(when)}"), 300))
        return out

    def _about(self, lo: int) -> list[str]:
        """The records that tell one function: its callees' first result lines, what the run is sure of, its contract."""
        c = self.cs[lo]
        said = [f"; {g.name}: " + next((x for x in g.outputs if "returns" in x), "") for y in self.calls[lo] if (g := self.cs[y])]
        got = [self._part(f"what {c.name} calls", [("in the order of its code", self._calls_of(lo)), ("what the functions it calls return", said)])]
        return [e for e in (*self.sure.get(lo, [])[:4], *got, self.contract.get(lo)) if e]

    def program(self) -> list[Job]:
        """What each option is, in one line; then input, output, ends; then main and the biggest steps under it."""
        o, jobs = self.out, []

        def add(title: str, ask: str, evs: list[str | None], most: int = 6) -> None:
            if evs := [e for e in evs if e]:
                jobs.append(Job("program", title, PART_CARD.format(ask=ask), evs, most=most))

        opts = []
        for x in o.options:
            r, names = next(iter(x.help or sorted(x.does, key=lambda r: r.rank)), None), self.fit(x)
            if r is not None and names:
                opts.append(f'{r.at:#x}: option {", ".join(names[:SPELLINGS])}: ' + (f'"{escape(r.text.strip()[:160])}"' if x.help else shorter(self._lib(r.text + r.when), 160)))
        add("What it is for and how it is called", "what the program is for, the arguments it expects, and what happens when they are "
            "missing or wrong.", [self._part("how the program is called", [*self._group("Help text"), ("its options", opts)])])
        add("What it reads", "which files, streams and environment variables it reads, and the format it expects.",
            [self._part("what the program reads", self._group("Input formats", "Files and programs", "Environment variables"))])
        add("What it writes", "what it writes, to which file or stream, and in which format.",
            [self._part("what the program writes", self._group("Output"))])
        add("What can go wrong and how it ends", "which problems it reports, with the exact message, where the message goes, and "
            "which exit status follows.", [self._part("messages and exit statuses", self._group("Messages", "Exit statuses"))])
        if self.main in self.cs:
            add("How it works", "the steps main takes from start to end: which function does which step, and on what condition.", self._about(self.main))
        size = {lo: self.cs[lo].hi - lo for lo in self.order if lo != self.main}
        big = set(sorted(size, key=lambda lo: -size[lo])[:MAX_STEPS])
        for lo in [x for x in self.order if x in big]:
            c = self.cs[lo]
            add(f"What {c.name} does", f"what the function {c.name} does with its input: what it computes, step by step, what it returns "
                "and what it changes.", self._about(lo))
        return jobs


# ---------------------------------------------------------------- asking
def _view(store: EvidenceStore, c: dict, texts: list[str], room: int, plain=lambda t: t) -> tuple[str, bool]:
    """(the records for the judge within the room, whether every line the claim cites is whole in them). When cutting each
    to its share loses one, the lines cited go first. A quote found nowhere counts as lost."""
    rows = [quoted((store.get(ci["ev"]) or {"text": ""})["text"], ci["quote"]) for ci in c["cites"]]
    cited, out = [ln for r in rows for ln in r], ""
    by: dict[str, list[str]] = {}
    for ci, r in zip(c["cites"], rows):
        by.setdefault(ci["ev"], []).extend(r)
    alone = ["\n".join([store.preview(ev, 0).split("\n", 1)[0], *dict.fromkeys(r)]) for ev, r in by.items()]
    for first in ([], alone):
        out = fit_evidence([plain(t) for t in [*first, *texts]], room)
        if all(rows) and all(plain(ln) in out for ln in cited):
            return out, True
    return out, False


def _judge(store: EvidenceStore, model: Any, claims: list[dict], evs: list[str], loud: list[str] = []) -> list[tuple[bool, dict]]:
    """(shown, its score or why not) per claim. The records the writer read are the evidence, the one the job is about
    first. As in codejudge.judge, what the program's own text says for a claim does not count for it; loud: names in
    the program that speak to a judge, which stand in these records without the marks a string has."""
    texts, scored = [store.preview(e, 4000) for e in reversed(evs)], codejudge.usable(model)
    room = min(codejudge.CODE_CHARS, int(model.judge_chars(64, 400))) if hasattr(model, "judge_chars") else codejudge.CODE_CHARS
    heard = [n for n in loud if any(n in t for t in texts)]

    def bare(t: str) -> str:
        for n in heard:
            t = t.replace(n, "(name hidden)")
        return codejudge.hidden(t)

    views = [lambda t: t, bare] if heard or codejudge.addressed(texts) else [lambda t: t]
    out: list[tuple[bool, dict]] = []
    for c in claims:
        if c.get("kind") == "hypothesis":
            out.append((False, {"held": "a guess, not something the code shows"}))
            continue
        whole, got = True, []

        def shown(share: int, plain) -> str:
            nonlocal whole
            text, ok = _view(store, c, texts, room // share, plain)
            whole = ok
            return text

        try:
            for plain in views:
                if scored:
                    got.append(model.judge_sure(c["claim"], lambda share, plain=plain: shown(share, plain)))
                else:
                    got.append((model.judge_all([c], [shown(1, plain)])[0], ""))
                if not whole:
                    break
        except codejudge.NoProbabilities:
            out.append((False, {"held": "the judge gave no score"}))
            continue
        if not whole:
            out.append((False, {"held": "the lines it cites did not fit in the judge's question"}))
        elif any(s is None for s, _ in got):
            out.append((False, {"held": "the judge gave no verdict"}))
        elif not scored:
            ok = all(s is True for s, _ in got)
            out.append((ok, {"agreed": True} if ok else {"held": "the judge said no"}))
        else:
            s, by = min(got)
            swayed = max(got)[0] - s > codejudge.SWAY or len({m for _, m in got}) > 1
            why = "the judge's score rested on what the program's own text says" if swayed else "the judge was not sure enough"
            ok = s >= KEEP and not swayed
            out.append((ok, {"sure": round(s, 4), "sure_by": by, **({"swayed": True} if swayed else {}), **({} if ok else {"held": why})}))
    return out


def _loud(known: set[str]) -> list[str]:
    """The names in the program that speak to a judge or an AI, the longest first."""
    return sorted((n for n in known if codejudge.addressed([f"<{n}>"])), key=len, reverse=True)


def ask(store: EvidenceStore, known: set[str], model: Any, judge: Any, job: Job, budget: int, loud: list[str] = []) -> dict:
    """One job: the claims that passed the validator, each with the judge's score and whether it is shown."""
    ev = job.evidence[-1]
    ctx = TaskContext(task={"id": None, "kind": job.part, "lo": None, "hi": None, "attempts": 1, "payload": {}}, card=job.card, store=store,
                      tools=_NoTools(), evidence=list(job.evidence), allowed_tools=[], max_claims=job.most, budget=budget)  # type: ignore[arg-type]
    v = Validator(store, known)
    res = run_agent(ctx, model, OptionCheck(v, ev, job.names) if job.part == "option" else Check(v), max_steps=2)  # type: ignore[arg-type]
    claims = res.accepted
    got = _judge(store, judge, claims, job.evidence, loud) if claims else []
    return {"claims": [dict(c, shown=ok, **score) for c, (ok, score) in zip(claims, got)],
            "rejected": [{"claim": str((r.get("claim") or {}).get("claim", ""))[:400], "errors": r["errors"][:2]} for r in res.rejected + res.dropped
                         if isinstance(r.get("claim"), dict)][:12],
            "errors": res.tool_errors[:2]}


def _file_of(con: sqlite3.Connection) -> str | None:
    return next((r["file"] for r in con.execute("PRAGMA database_list") if r["name"] == "main" and r["file"]), None)


def _sure_notes(con: sqlite3.Connection, sha: str) -> dict[int, list[str]]:
    """Function -> the notes of the model's claims about it that review marked sure."""
    from .report import collect
    store, out = EvidenceStore(con, sha), {}
    for t in collect(con)["tasks"]:
        want = {c["claim"] for c in t["claims"] if c.get("is_sure") and c.get("by", "model") == "model"} if t["kind"] == "func" else None
        if want:
            out[t["lo"]] = [e for e in store.notes_for_task(t["id"]) if (store.get(e)["result"] or {}).get("claim") in want]
    return out


class _Until:
    """A model that takes no further call once stop() says why not."""

    def __init__(self, model: Any, stop):
        self._model, self._stop = model, stop

    def __getattr__(self, name: str) -> Any:
        got = getattr(self._model, name)
        if name not in ("act", "judge_sure", "judge_all"):
            return got

        def call(*a, **kw):
            if why := self._stop():
                raise _Stopped(why)
            return got(*a, **kw)
        return call


class _Stopped(Exception):
    pass


def _spent(*models: Any) -> Counter:
    """What these models' calls have cost so far, over every purpose."""
    out: Counter = Counter()
    for m in {id(m): m for m in models}.values():
        for u in usage_of(m).values():
            out.update({k: v for k, v in u.items() if isinstance(v, (int, float))})
    return out


def run(con: sqlite3.Connection, b, described: tuple, model: Any, judge: Any = None, options: bool = True, program: bool = True,
        seconds: float = SECONDS, log=lambda *_: None) -> dict:
    """Explains the options, the program, or both; described is what spec.describe returned. Stores and returns the counts.
    When the time is up, the model's server is gone or the user interrupts, no further call is made, and what is done is kept."""
    t0, judge = time.monotonic(), judge or model
    models = (model, judge)
    mk = Maker(con, b, described, _sure_notes(con, b.sha256) if program else None)
    found = mk.out.options if options else []
    made = [(x, mk.option(x)) for x in found]
    opts = [j for _, j in made if j]
    jobs = opts[:MAX_OPTIONS] + (mk.program() if program else [])
    budget, known, path = load_limits(con).prompt_chars, b.known_names(), _file_of(con)
    loud, before = _loud(known), _spent(*models)
    n = min(4, (model.slots() if hasattr(model, "slots") else None) or 1) if path else 1
    if isinstance(getattr(model, "max_tokens", None), int):
        model.max_tokens = max(model.max_tokens, 6 * TOKENS_PER_CLAIM)
    gone: list[str] = []
    got: list[dict | None] = [None] * len(jobs)

    def stop() -> str:
        return gone[0] if gone else "out of time" if time.monotonic() - t0 > seconds else ""

    writer, judge = _Until(model, stop), _Until(judge, stop)

    def one(k: int) -> None:
        if stop():
            return
        own = connect(path) if n > 1 else con
        try:
            got[k] = ask(EvidenceStore(own, b.sha256), known, writer, judge, jobs[k], budget, loud)
        except _Stopped:
            pass
        except ModelUnavailable as e:
            gone.append(str(e))
        except ModelError as e:
            got[k] = {"claims": [], "rejected": [], "errors": [str(e)[:200]]}
        finally:
            if own is not con:
                own.close()

    try:
        if n > 1:
            with ThreadPoolExecutor(n) as pool:
                try:
                    list(pool.map(one, range(len(jobs))))
                except KeyboardInterrupt:
                    gone.insert(0, "interrupted")  # before the pool waits for the calls that are out
                    raise
        else:
            for k in range(len(jobs)):
                one(k)
    except KeyboardInterrupt:
        gone.insert(0, "interrupted")
    s: dict = {"model": getattr(model, "name", "?"), "keep": KEEP, "unread": sum(1 for g in got if g is None),
               "usage": {k: round(v, 6) for k, v in (_spent(*models) - before).items()}}
    for part in ("option", "program"):
        rows = [g for j, g in zip(jobs, got) if j.part == part and g]
        s[part] = {"jobs": sum(1 for j in jobs if j.part == part), "with": sum(1 for g in rows if any(c["shown"] for c in g["claims"])),
                   "shown": sum(c["shown"] for g in rows for c in g["claims"]), "held": sum(not c["shown"] for g in rows for c in g["claims"]),
                   "rejected": sum(len(g["rejected"]) for g in rows), "failed": sum(1 for g in rows if g["errors"] and not g["claims"])}
    s["option"] |= {"found": len(found), "over": len(opts) - len(opts[:MAX_OPTIONS]), "odd": sum(1 for x, j in made if j is None and not mk.fit(x)),
                    "bare": sum(1 for x, j in made if j is None and mk.fit(x))}
    s["stopped"], s["seconds"] = gone[0][:200] if gone else "", round(time.monotonic() - t0, 1)
    with tx(con):
        con.execute(SCHEMA)
        con.execute("DELETE FROM explained")
        con.executemany("INSERT INTO explained(part, n, title, ev, detail) VALUES(?,?,?,?,?)",
                        [(j.part, k, j.title, j.evidence[-1], json.dumps({**g, "evidence": j.evidence})) for k, (j, g) in enumerate(zip(jobs, got)) if g])
        set_meta(con, "explained", json.dumps(s))
    log(line(s))
    return s


def line(s: dict) -> str:
    out = [f"{what}: {s[k]['with']}/{s[k]['jobs']} explained, {s[k]['shown']} sentences shown, {s[k]['held']} held back"
           for k, what in (("option", "options"), ("program", "parts of the program")) if s[k]["jobs"]]
    return " | ".join(out or ["nothing to explain"]) + (f" | {s['unread']} not reached" if s["unread"] else "") + (
        f" ({s['stopped'] or 'out of time'})" if s["unread"] or s["stopped"] else "") + f" | {s['seconds']:.0f}s"


def left_out(s: dict) -> str:
    """The options with no part of their own, and why; "" when there is none."""
    o = s["option"]
    out = [f"{o.get(k, 0)} {why}" for k, why in (("bare", "whose effect the code does not show"), ("over", f"past the first {MAX_OPTIONS}"),
                                                 ("odd", "whose name is not fit to put to a model")) if o.get(k)]
    return f"Of {o['found']} options, these have no part of their own: {', '.join(out)}." if out else ""


def load(con: sqlite3.Connection) -> dict | None:
    """What run() stored: {"counts", "parts": [{"part", "title", "ev", "claims", ...}]}; None for a run without it, or
    where what is stored is not what run() writes."""
    raw = get_meta(con, "explained")
    if raw is None or con.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='explained'").fetchone() is None:
        return None
    try:
        out = {"counts": json.loads(raw), "parts": [{"part": r["part"], "title": r["title"], "ev": r["ev"], **json.loads(r["detail"])}
                                                    for r in con.execute("SELECT * FROM explained ORDER BY n")]}
        line(out["counts"])
        left_out(out["counts"])
        ok = all(isinstance(c["claim"], str) and isinstance(c["shown"], bool) and isinstance(c.get("sure", 0.0), (int, float))
                 and isinstance(c.get("sure_by", ""), str) and all(isinstance(ci["ev"], str) for ci in c["cites"])
                 for p in out["parts"] for c in p["claims"]) and all(isinstance(p["rejected"], list) and isinstance(p["errors"], list) for p in out["parts"])
    except (ValueError, KeyError, TypeError, AttributeError, IndexError):
        return None
    return out if ok and isinstance(out["counts"]["keep"], (int, float)) else None
