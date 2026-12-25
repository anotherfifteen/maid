"""The model explains what code computed: each option from the command line to its effect, and the whole program.

Two experiments, both off (`--option-paths on`, `--program-report on`; `maid explain` does it to a finished
run). spec.py says in conditions and calls what an option changes; someone who must rewrite the program wants
it in words. The model gets one small job at a time, one option or one part of the program, and reads only
records code made: the option's path (`option.path`), the contracts of the functions on it, the behaviour
lines, and notes review marked sure.

Nothing here changes a claim of the run: it comes after the analysis and after spec.py, and is kept in a table
of its own. A sentence is shown when it passes

1. the validator every claim passes, with exact quotes from the records it cites;
2. for an option, two checks of its own: the claim names the option and cites its path, and a line that runs
   only without the option is not told as what the option does;
3. the judge, asked about the records the writer read: how sure it is that every part is right must reach KEEP,
   the bar for a claim marked sure (unsure.py).

What fails is kept in the table with its score and counted in the report, not shown.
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
from .db import connect, from_db, get_meta, set_meta, tx
from .evidence import EvidenceStore
from .limits import TOKENS_PER_CLAIM, load as load_limits
from .llm import ModelError, ModelUnavailable, fit_evidence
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
    "\"with {first}\" marks what runs only if the option was given, \"not with {first}\" what runs only if it was not. Name "
    "the option in every claim, cite the option.path line each claim rests on, and leave out what the lines do not show. "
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


class OptionCheck:
    """The validator, and for an option the two mistakes code can see in a claim about its path."""

    def __init__(self, v: Validator, ev: str, names: list[str]):
        self.v, self.ev, self.names = v, ev, names

    def check(self, claim: object) -> Verdict:
        got = self.v.check(claim)
        if got.ok and (why := self._wrong(got.claim)):
            return Verdict(False, got.claim, [why])
        return got

    def _wrong(self, c: dict) -> str | None:
        text, who = c["claim"], "|".join(re.escape(n) for n in sorted(self.names, key=len, reverse=True))
        if not re.search(rf"(?<![\w-])(?:{who})(?![\w-])", text):
            return f"name the option ({self.names[0]}) in the claim"
        rec = self.v.store.get(self.ev)
        rows = [ln for ln in rec["text"].splitlines() if any(ci["ev"] == self.ev and norm(ci["quote"]) in norm(ln) for ci in c["cites"])]
        if not rows:
            return f"cite the line of {self.ev} (the option's path) that the claim rests on"
        without = re.search(r"(?i)\b(?:without|unless|omit\w*|absent|lacks?|lacking|leav\w+ out|(?:is|was|are) (?:not|n't)|isn't|wasn't|not (?:given|set|used|passed|specified)|"
                            r"no|not|never|disabl\w*|suppress\w*|skip\w*|prevent\w*|avoid\w*|stops?|instead|turns? off|otherwise|by default)\b", text)
        how = {m[1] for ln in rows if (m := re.match(r"0x[0-9a-f]+: (with|not with|depends on) -", ln))}
        plain = any(not re.match(r"0x[0-9a-f]+: (?:with|not with|depends on|help for) -", ln) for ln in rows)
        if how == {"not with"} and not plain and not without:
            return f"the lines cited run only when {self.names[0]} was NOT given: say what the program does without it, or what the option stops"
        if "not with" not in how and (m := re.search(rf"(?i)\b(?:without|unless|if not)\s+(?:the\s+)?(?:option\s+)?[`'\"]?(?:{who})(?![\w-])", text)) and how == {"with"}:
            return f"the lines cited run only when {self.names[0]} was given, and the claim says \"{m[0]}\""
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
        does, later = sorted(x.does, key=lambda r: r.rank), sorted(x.decides, key=lambda r: r.rank)
        if not does and not later:
            return None
        who, first = ", ".join(x.names) + (f" (takes {x.value})" if x.value else ""), x.names[0]
        on = self._on_path(does + later)
        ways = [w for lo in on[:8] if (w := self._way(lo))]
        text = _fit([f"; the path of option {who} through the code"], [
            ("what the help text says about it", [f'{r.at:#x}: help for {first}: "{r.text.strip()[:240]}"' for r in {r.text: r for r in x.help}.values()][:4]),
            ("what the program does on reading it", [self._row(r, f"{first}: ") for r in does[:24]]),
            ("what depends on it later", [self._row(r, r.how.format(first) + ": ") for r in later[:30]]),
            ("how main gets to the functions named", [f"; {w}" for w in ways])])
        ev = self.store.put(PATH, VERSION, {"option": first}, text, {"names": x.names, "functions": on[:12]})
        contracts = [self.contract[lo] for lo in on if lo in self.contract and lo != self.main][:CONTRACTS]
        return Job("option", who, OPTION_CARD.format(who=who, first=first), [*reversed(contracts), ev], list(x.names), 4)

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
            r = next(iter(x.help or sorted(x.does, key=lambda r: r.rank)), None)
            if r is not None:
                opts.append(f'{r.at:#x}: option {", ".join(x.names)}: ' + (f'"{r.text.strip()[:160]}"' if x.help else shorter(self._lib(r.text + r.when), 160)))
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
def _judge(store: EvidenceStore, model: Any, claims: list[dict], evs: list[str]) -> list[tuple[bool | None, dict]]:
    """(passes, the score and whose it is) per claim. The records the writer read are the evidence, the one the
    job is about first. As in codejudge.judge, what the program's own text says for a claim does not count for it."""
    texts = [store.preview(e, 4000) for e in reversed(evs)]
    if codejudge.usable(model):
        room = min(codejudge.CODE_CHARS, int(model.judge_chars(64, 400))) if hasattr(model, "judge_chars") else codejudge.CODE_CHARS
        views = [texts, [codejudge.hidden(x) for x in texts]] if codejudge.addressed(texts) else [texts]
        try:
            out: list[tuple[bool | None, dict]] = []
            for c in claims:
                got = [model.judge_sure(c["claim"], lambda share, v=v: fit_evidence(v, room // share)) for v in views]
                if any(s is None for s, _ in got):
                    out.append((None, {}))
                    continue
                s, by = min(got)
                swayed = max(got)[0] - s > codejudge.SWAY or len({m for _, m in got}) > 1
                out.append((s >= KEEP and not swayed, {"sure": round(s, 4), "sure_by": by, **({"swayed": True} if swayed else {})}))
            return out
        except codejudge.NoProbabilities:
            pass
    return [(v, {}) for v in model.judge_all(claims, texts)]


def ask(store: EvidenceStore, known: set[str], model: Any, judge: Any, job: Job, budget: int) -> dict:
    """One job: the claims that passed the validator, each with the judge's score and whether it is shown."""
    ev = job.evidence[-1]
    ctx = TaskContext(task={"id": None, "kind": job.part, "lo": None, "hi": None, "attempts": 1, "payload": {}}, card=job.card, store=store,
                      tools=_NoTools(), evidence=list(job.evidence), allowed_tools=[], max_claims=job.most, budget=budget)  # type: ignore[arg-type]
    v = Validator(store, known)
    res = run_agent(ctx, model, OptionCheck(v, ev, job.names) if job.part == "option" else v, max_steps=2)  # type: ignore[arg-type]
    claims = res.accepted[:job.most]
    got = _judge(store, judge, claims, job.evidence) if claims else []
    return {"claims": [dict(c, shown=ok is True, **score) for c, (ok, score) in zip(claims, got)],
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


def run(con: sqlite3.Connection, b, described: tuple, model: Any, judge: Any = None, options: bool = True, program: bool = True,
        seconds: float = SECONDS, log=lambda *_: None) -> dict:
    """Explains the options, the program, or both; described is what spec.describe returned. Stores and returns the counts."""
    t0, judge = time.monotonic(), judge or model
    mk = Maker(con, b, described, _sure_notes(con, b.sha256) if program else None)
    jobs = [j for x in mk.out.options[:MAX_OPTIONS] if (j := mk.option(x))] if options else []
    jobs += mk.program() if program else []
    budget, known, path = load_limits(con).prompt_chars, b.known_names(), _file_of(con)
    n = min(4, (model.slots() if hasattr(model, "slots") else None) or 1) if path else 1
    if isinstance(getattr(model, "max_tokens", None), int):
        model.max_tokens = max(model.max_tokens, 6 * TOKENS_PER_CLAIM)
    gone: list[str] = []

    def one(job: Job) -> dict | None:
        if gone or time.monotonic() - t0 > seconds:
            return None
        own = connect(path) if n > 1 else con
        try:
            return ask(EvidenceStore(own, b.sha256), known, model, judge, job, budget)
        except ModelUnavailable as e:
            gone.append(str(e))
        except ModelError as e:
            return {"claims": [], "rejected": [], "errors": [str(e)[:200]]}
        finally:
            if own is not con:
                own.close()
        return None

    if n > 1:
        with ThreadPoolExecutor(n) as pool:
            got = list(pool.map(one, jobs))
    else:
        got = [one(j) for j in jobs]
    s: dict = {"model": getattr(model, "name", "?"), "keep": KEEP, "unread": sum(1 for g in got if g is None)}
    for part in ("option", "program"):
        rows = [g for j, g in zip(jobs, got) if j.part == part and g]
        s[part] = {"jobs": sum(1 for j in jobs if j.part == part), "with": sum(1 for g in rows if any(c["shown"] for c in g["claims"])),
                   "shown": sum(c["shown"] for g in rows for c in g["claims"]), "held": sum(not c["shown"] for g in rows for c in g["claims"]),
                   "rejected": sum(len(g["rejected"]) for g in rows)}
    s["stopped"], s["seconds"] = (gone or [""])[0][:200], round(time.monotonic() - t0, 1)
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
    return " | ".join(out or ["nothing to explain"]) + (f" | {s['unread']} not reached" if s["unread"] else "") + f" | {s['seconds']:.0f}s"


def load(con: sqlite3.Connection) -> dict | None:
    """What run() stored: {"counts", "parts": [{"part", "title", "ev", "claims", ...}]}; None for a run without it."""
    raw = get_meta(con, "explained")
    if raw is None or con.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='explained'").fetchone() is None:
        return None
    return {"counts": json.loads(raw), "parts": [{"part": r["part"], "title": r["title"], "ev": r["ev"], **json.loads(r["detail"])}
                                                  for r in con.execute("SELECT * FROM explained ORDER BY n")]}
