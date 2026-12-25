"""Incremental re-checking: a code verdict on a claim is stored under a key made of everything it
depends on, and is computed again only when one of those changes.

A claim's code checks (the validator, then the computed checks of claimcheck.py and tracecheck.py)
are a function of:
  - the claim as posted (text, kind, cites with their quotes and addresses),
  - the content of every evidence record it cites (tool, version, args, range, text, result),
  - the binary (its sha256: the checker reads its bytes, the validator its names),
  - the task (kind, key, range: the checker looks up the function there),
  - the checking code: maid's version plus a hash of the source of every maid module the
    validator and the checkers import (so an edited rule or shape changes the key even when the
    version string does not), and which checkers ran (none, symbolic, trace with a hash of the trace).
The key is a sha256 over all of these. Review (verify.py) looks a claim up before checking it and
stores what it found; `maid recheck` walks a finished run's claims with today's code and re-checks
only the claims whose key is new, then records what changed on the board (docs/USAGE.md).

The judge is a model, not code, and `maid recheck` does not re-ask it. Review keeps the whole-code judge's
scores in the same table, under the exact questions and the model file (codejudge._ask), so a review
repeated after an outage or a rework does not ask them again.
"""

from __future__ import annotations

import ast
import hashlib
import json
import os
import sqlite3
import time
from functools import lru_cache
from typing import Any

from . import __version__
from .evidence import canon

VERSION = "recheck-1"
ROOTS = ("validator", "claimcheck", "tracecheck", "recheck")
LEAVES = ("verify",)
BOUNDARY = ("binary", "trace", "unsafe", "recheck")
JUDGE_MARKS = ("judge", "judge_reason", "sure", "sure_by", "swayed")  # what the judge's step adds to a claim
MARKS = ("check", "judge_line", *JUDGE_MARKS)
FIELDS = MARKS + ("kind", "confidence")  # what a recheck may change on a kept claim (the validator downgrades)
# made when first used, not by db.connect: a schema bump would rewrite every run database a reader
# opens (the committed bench databases among them)
SCHEMA = """CREATE TABLE IF NOT EXISTS checks(
  key TEXT PRIMARY KEY,
  task_id INTEGER,
  claim TEXT NOT NULL,
  verdict TEXT NOT NULL,
  created REAL NOT NULL
)"""


def _sha(obj: Any) -> str:
    return hashlib.sha256(canon(obj).encode()).hexdigest()


def _imports(tree: ast.Module, lazy: bool) -> list[str]:
    """The maid modules a module imports: all of them (lazy: inside functions too, as claimcheck does
    `from .vm import interpreters`), or only those it imports when it loads."""
    out: list[str] = []
    if lazy:
        nodes = [n for n in ast.walk(tree) if isinstance(n, ast.ImportFrom)]
    else:
        nodes, stack = [], list(tree.body)
        while stack:
            n = stack.pop()
            if isinstance(n, ast.ImportFrom):
                nodes.append(n)
            elif isinstance(n, (ast.If, ast.Try)):
                stack += n.body + n.orelse + getattr(n, "finalbody", []) + [x for h in getattr(n, "handlers", [])
                                                                             for x in h.body]
    for n in nodes:
        if n.level == 1:
            out += [n.module] if n.module else [a.name for a in n.names]
    return out


@lru_cache(maxsize=1)
def fingerprint() -> str:
    """maid's version and the source of the checking code (code_modules)."""
    return "code:" + _sha([VERSION, __version__, sorted(code_modules().items())])[:16]


def code_modules() -> dict[str, str]:
    """The source hash of each module of the checking code: the source of the checking code: the ROOTS modules and every maid module
    they import, followed transitively, plus LEAVES (verify.py: how review turns a check into a
    strike, without its imports of the run machinery). Imports inside functions are followed too,
    except in BOUNDARY modules (the file parsers, the tracer, this module), whose function-level
    imports reach the whole run machinery; their load-time imports are still followed."""
    here = os.path.dirname(os.path.abspath(__file__))
    seen: dict[str, str] = {}
    todo = [(m, True) for m in ROOTS] + [(m, False) for m in LEAVES]
    while todo:
        mod, follow = todo.pop()
        if mod in seen:
            continue
        path = os.path.join(here, *mod.split(".")) + ".py"
        if not os.path.exists(path):
            path = os.path.join(here, *mod.split("."), "__init__.py")
        try:
            src = open(path, encoding="utf-8").read()
        except OSError:
            seen[mod] = "missing"
            continue
        seen[mod] = hashlib.sha256(src.encode()).hexdigest()
        if follow:
            todo += [(m, True) for m in _imports(ast.parse(src), lazy=mod not in BOUNDARY)]
    return seen


def checker_id(checker: Any) -> str:
    """Which computed checks ran: none, the symbolic checker, a trace (named by its content)."""
    if checker is None:
        return "none"
    sym = getattr(checker, "symbolic", None)
    traced = getattr(checker, "traced", None)
    if hasattr(checker, "symbolic") and hasattr(checker, "traced"):  # tracecheck.Combined
        return "+".join(p for p in (checker_id(sym) if sym is not None else "", checker_id(traced) if traced
                                    is not None else "") if p) or "none"
    t = getattr(checker, "t", None)
    if t is not None and hasattr(t, "as_dict"):  # tracecheck.TraceChecker
        return "trace:" + _sha(t.as_dict())[:12]
    return type(checker).__name__ + _solver()


def _solver() -> str:
    """The symbolic checks' optional SMT backend (symex._smt: z3 with memory safety off), by its
    version and maid's adapter source: turning it on can refute what sampling alone let pass."""
    from . import symex
    try:
        smt = symex._smt()
    except Exception:  # noqa: BLE001  no backend is what the checks then use
        smt = None
    if smt is None:
        return ""
    try:
        from . import unsafe
        z3 = unsafe.load("z3")
        ver = z3.get_version_string() if z3 is not None else "?"
    except Exception:  # noqa: BLE001
        ver = "?"
    src = getattr(smt, "__file__", "") or ""
    try:
        digest = hashlib.sha256(open(src, "rb").read()).hexdigest()[:12]
    except OSError:
        digest = "?"
    return f"+smt:z3-{ver}:{digest}"


def content(rec: dict | None) -> str:
    """The content hash of an evidence record as stored now (an edited record hashes differently
    even though its ID does not change)."""
    if rec is None:
        return "missing"
    return _sha([rec["tool"], rec["version"], rec["args"], rec["lo"], rec["hi"], rec["text"], rec["result"],
                 rec.get("derived_from")])[:16]  # provenance: the validator's dynamic-record rule reads it


def bare(claim: dict) -> dict:
    """The claim without what review adds to it, so a posted claim and a reviewed one key alike."""
    return {k: v for k, v in claim.items() if k not in MARKS}


class Cache:
    """Code verdicts of one run's claims, in the run's database."""

    def __init__(self, con: Any, sha: str, checker: Any = None, read: bool = True, write: bool = True):
        self.con, self.read, self.write = con, read, write
        self.base = [sha, fingerprint(), checker_id(checker)]
        self.hits = self.misses = 0
        if write:
            con.execute(SCHEMA)

    def key(self, stage: str, task: dict, claim: dict, rules: bool, store: Any) -> str:
        cites = [ci.get("ev") for ci in claim.get("cites") or []]
        return _sha(self.base + [stage, [task.get("kind"), task.get("key"), task.get("lo"), task.get("hi")],
                                 bare(claim), bool(rules), [content(store.get(e)) for e in cites]])

    def get(self, key: str) -> dict | None:
        if not self.read:
            self.misses += 1
            return None
        try:
            row = self.con.execute("SELECT verdict FROM checks WHERE key=?", (key,)).fetchone()
        except sqlite3.OperationalError:  # a run from before recheck.py, opened without writing
            row = None
        if row is None:
            self.misses += 1
            return None
        self.hits += 1
        return json.loads(row[0])

    def put(self, key: str, task: dict, claim: dict, verdict: dict) -> None:
        if not self.write:
            return
        self.con.execute("INSERT OR REPLACE INTO checks(key, task_id, claim, verdict, created) VALUES(?,?,?,?,?)",
                         (key, task.get("id"), claim.get("claim", ""), json.dumps(verdict), time.time()))


def validate(validator: Any, task: dict, claim: dict, rules: bool, store: Any,
             cache: Cache | None) -> tuple[bool, list[str], dict]:
    """The validator's verdict on a claim: (ok, errors, the claim as the validator returns it)."""
    key = cache.key("validator", task, claim, rules, store) if cache is not None else None
    if key is not None and (hit := cache.get(key)) is not None:
        return hit["ok"], hit["errors"], hit["claim"]
    v = validator.check(claim)
    out = (bool(v.ok), list(v.errors), v.claim if v.ok else claim)
    if key is not None:
        cache.put(key, task, claim, {"ok": out[0], "errors": out[1], "claim": out[2]})
    return out


# ---------------------------------------------------------------------------- maid recheck


def _state(board: Any, task: dict) -> tuple[list[dict], set[str], dict[str, dict], dict[str, dict]]:
    """A done task's latest attempt as the report sees it: the posted claims, which of them the rules
    made, the struck claims (by text) with their posts, the marks on the kept ones."""
    th = board.thread(task["id"])
    att = task["attempts"]
    mine = [m for m in th if m["body"].get("attempt") == att]
    posted = [m["body"] for m in mine if m["kind"] == "claim"]
    claims = [b["claim"] for b in posted]
    rules = {b["claim"]["claim"] for b in posted if b.get("by") == "rules"}
    struck: dict[str, dict] = {}
    marks: dict[str, dict] = {}
    lowered: dict[str, dict] = {}
    for m in mine:
        b = m["body"]
        if m["kind"] == "review" and b.get("approved"):
            marks.update(b.get("marks") or {})
        elif m["kind"] == "disputed":
            struck[b["claim"]["claim"]] = b
        elif m["kind"] == "restored":
            struck.pop(b["claim"]["claim"], None)
            keep = {k: v for k, v in marks.get(b["claim"]["claim"], {}).items() if k in JUDGE_MARKS}
            marks[b["claim"]["claim"]] = {**keep, **{k: b["claim"][k] for k in ("check", "kind", "confidence")
                                                     if k in b["claim"]}}
        elif m["kind"] == "recheck":
            marks.update(b.get("marks") or {})
        elif m["kind"] == "comment" and isinstance(b.get("downgraded"), dict):  # review's own downgrade
            d = b["downgraded"]
            lowered[d.get("claim", "")] = {k: d[k] for k in ("kind", "confidence") if k in d}
    for text, low in lowered.items():  # what the report shows before any recheck: marks come after
        marks[text] = {**low, **marks.get(text, {})}
    return claims, rules, struck, marks


def _by_code(post: dict) -> bool:
    """The claim was struck by code (a computed refutation or an earlier recheck), not by the judge:
    code can take it back."""
    c = post["claim"]
    return post.get("by") == "recheck" or (c.get("check") or {}).get("result") == "refuted"


def recheck(con: Any, binary: Any, symbolic: bool = True, force: bool = False, dry_run: bool = False) -> dict:
    """Re-check every done task's claims with today's validator and computed checks, re-running only
    the claims whose key (above) is not in the run's cache. What changed is posted on the board:
    `disputed` (by "recheck") for a kept claim that now fails, `restored` for a claim code struck
    before that now passes, `recheck` with new marks for a kept claim whose check, kind or confidence changed.
    A claim citing the note of a claim struck here is struck with it, and so on down the chain."""
    if dry_run:  # the computed checks store evidence records as they go: undo all of it at the end
        con.execute("BEGIN IMMEDIATE")
        try:
            return _recheck(con, binary, symbolic, force, True)
        finally:
            con.execute("ROLLBACK")
    return _recheck(con, binary, symbolic, force, False)


def _recheck(con: Any, binary: Any, symbolic: bool, force: bool, dry_run: bool) -> dict:
    from .board import Board
    from .db import set_meta, tx
    from .evidence import EvidenceStore
    from . import facts
    from .validator import Validator
    from .verify import facts_mark, picked
    from .verify import symbolic as run_symbolic

    board = Board(con)
    real = EvidenceStore(con, binary.sha256)
    store = _View(real)  # notes as today's verdicts would write them (kind, confidence)
    validator = Validator(store, binary.known_names())
    checker = _checker(con, binary) if symbolic else _checker(con, binary, symbolic=False)
    cache = Cache(con, binary.sha256, checker, read=not force)
    tasks = sorted(board.tasks(state="done"), key=lambda t: t["id"])
    states = {t["id"]: _state(board, t) for t in tasks}
    notes: dict[int, dict[str, dict]] = {}  # task -> note ev -> its record's claim (args.claim, result)
    for t in tasks:
        notes[t["id"]] = {}
        for ev in real.notes_for_task(t["id"]):
            rec = real.get(ev)
            if rec:
                notes[t["id"]][ev] = {"claim": (rec["args"] or {}).get("claim", ""),
                                      "result": rec["result"] if isinstance(rec["result"], dict) else {}}
    memo: dict[tuple, tuple] = {}
    fresh: set[tuple] = set()  # claims some check of which ran again (not found in the cache)

    def judge_one(t: dict, c: dict, rules: bool, dead: set[str]) -> tuple[str, dict, str]:
        """(kept|struck, the claim with its marks, why) for one claim."""
        bad = [ci["ev"] for ci in c.get("cites") or [] if ci.get("ev") in dead]
        if bad:
            fresh.add((t["id"], c["claim"]))
            return "struck", c, f"cites {', '.join(bad)}, the note of a claim struck by recheck"
        # a cited note whose claim today's validator lowered is read as lowered: part of the memo key
        k = (t["id"], c["claim"], canon([store.over.get(ci.get("ev")) for ci in c.get("cites") or []]))
        if k not in memo:
            before = cache.misses
            ok, errors, v = validate(validator, t, c, rules, store, cache)
            if not ok:
                memo[k] = ("struck", c, "fails today's validator: " + "; ".join(errors))
            elif not rules and picked(v, store, any_version=True):
                # code wrote it from a line of computed facts: it stands while today's facts.py states that line
                fresh.add((t["id"], c["claim"]))
                rec = store.get(v["picked"])
                try:
                    still = v["claim"] in facts.stated(binary, int(rec["args"]["addr"], 16))
                except Exception:  # noqa: BLE001 - facts that cannot be computed today are not stated today
                    still = False
                memo[k] = ("kept", facts_mark(v, store, any_version=True), "") if still else \
                    ("struck", v, "today's facts.py does not compute the line this claim was written from")
            elif checker is None or rules:
                memo[k] = ("kept", v, "")
            else:
                kept, refuted = run_symbolic(t, [v], set(), store, checker, cache)
                if refuted:
                    r = refuted[0]
                    memo[k] = ("struck", r, r.get("judge_reason", "refuted"))
                else:
                    memo[k] = ("kept", kept[0], "")
            if cache.misses > before:
                fresh.add((t["id"], c["claim"]))
        return memo[k]

    dead: set[str] = set()
    seen_states: set[str] = set()
    while True:  # settle the note chain: a struck claim strikes its citers, a lowered one is read lowered
        verdicts: dict[int, list] = {}
        for t in tasks:
            claims, rules, struck, marks = states[t["id"]]
            out = []
            for c in claims:
                post = struck.get(c["claim"])
                if post is not None and not _by_code(post):
                    continue  # the judge's label stays; recheck does not re-ask a model
                out.append((c, post, judge_one(t, c, c["claim"] in rules, dead)))
            verdicts[t["id"]] = out
        now_dead, over = set(dead), {}
        for t in tasks:
            by_text = {c["claim"]: v for c, _, v in verdicts[t["id"]]}
            for ev, n in notes[t["id"]].items():
                v = by_text.get(n["claim"])
                if v is None:
                    continue
                if v[0] == "struck":
                    now_dead.add(ev)
                    continue
                low = {f: v[1].get(f) for f in ("kind", "confidence")}
                if any(low[f] is not None and low[f] != n["result"].get(f) for f in low):
                    over[ev] = {f: x for f, x in low.items() if x is not None}
        state = canon([sorted(now_dead), over])
        if now_dead == dead and over == store.over or state in seen_states:
            break
        seen_states.add(state)
        dead, store.over = now_dead, over

    summary = {"claims": 0, "hits": 0, "rechecked": 0, "struck": [], "restored": [], "marks": 0, "emptied": []}
    with tx(con):
        for t in tasks:
            claims, rules, struck, marks = states[t["id"]]
            new_marks = {}
            for c, post, (verdict, out, why) in verdicts[t["id"]]:
                summary["claims"] += 1
                was_struck = post is not None
                if verdict == "struck" and not was_struck:
                    summary["struck"].append({"task": t["id"], "claim": c["claim"], "why": why})
                    if not dry_run:
                        board.post(t["id"], "recheck", "disputed", {"attempt": t["attempts"], "by": "recheck",
                                                                    "claim": dict(out, judge_reason=why[:600])})
                elif verdict == "kept" and was_struck:
                    summary["restored"].append({"task": t["id"], "claim": c["claim"]})
                    if not dry_run:
                        board.post(t["id"], "recheck", "restored", {"attempt": t["attempts"], "claim": out})
                elif verdict == "kept":
                    # the whole check (its facts and evidence record, not only proved/unknown) and the
                    # kind and confidence today's validator gives the claim
                    old = marks.get(c["claim"], {})
                    now = {"check": out.get("check"), "kind": out.get("kind"), "confidence": out.get("confidence")}
                    was = {"check": old.get("check"), "kind": old.get("kind", c.get("kind")),
                           "confidence": old.get("confidence", c.get("confidence"))}
                    if now != was:
                        mark = {**old, **{k: v for k, v in now.items() if v is not None}}
                        if now["check"] is None:
                            mark.pop("check", None)
                        new_marks[c["claim"]] = mark
            if new_marks:
                summary["marks"] += len(new_marks)
                if not dry_run:
                    board.post(t["id"], "recheck", "recheck", {"attempt": t["attempts"], "marks": new_marks})
            if verdicts[t["id"]] and all(v[0] == "struck" for _, _, v in verdicts[t["id"]]):
                summary["emptied"].append(t["id"])
        summary["rechecked"] = len(fresh)
        summary["hits"] = summary["claims"] - summary["rechecked"]
        if not dry_run:
            set_meta(con, "recheck", canon({"code": fingerprint(), "checker": checker_id(checker), "at": time.time(),
                                            "struck": len(summary["struck"]), "restored": len(summary["restored"])}))
    return summary


class _View:
    """The evidence store with some note records read as today's verdicts would write them: a note's
    claim that today's validator lowered (kind, confidence) is read lowered by the claims citing it,
    as the validator caps what a note can support by the note's kind. Everything else, writes
    included, goes to the store."""

    def __init__(self, store: Any):
        self._store, self.over = store, {}

    def get(self, ev_id: str) -> dict | None:
        rec = self._store.get(ev_id)
        if rec is not None and ev_id in self.over and isinstance(rec.get("result"), dict):
            rec = dict(rec, result={**rec["result"], **self.over[ev_id]})
        return rec

    def __getattr__(self, name: str) -> Any:
        return getattr(self._store, name)


def _checker(con: Any, binary: Any, symbolic: bool = True) -> Any:
    """The checkers a run of this binary uses (worker.Worker.checker): symbolic, plus the trace when
    the run's program was traced."""
    from .db import get_meta
    traced = None
    raw = get_meta(con, "trace") or ""
    if raw:
        try:
            from .trace import Trace
            from .tracecheck import TraceChecker
            traced = TraceChecker(binary, Trace.of(json.loads(raw)))
        except Exception:  # noqa: BLE001  a damaged trace costs the trace checks, as in a run
            traced = None
    sym = None
    if symbolic:
        from .claimcheck import Checker
        try:
            sym = Checker(binary)
        except Exception:  # noqa: BLE001
            sym = None
    if traced is not None:
        from .tracecheck import Combined
        return Combined(sym, traced)
    return sym
