"""The computed description of a program: a contract for every function (contracts.py) and what its user
meets (outside.py), kept as evidence and shown in the report beside the claims.

It runs after the analysis, so no model sees any of it and no task's claims change. Three gates come
before a line is shown: the contract must fit single paths walked another way (replay.py), the record must
be stored whole, and the line, put as a claim that cites it, must pass the validator every claim passes.
What fails is left out and counted as a mistake in maid's rules.
"""

from __future__ import annotations

import json
import re
import sqlite3
import time
from collections import Counter

from . import contracts, outside, replay
from .contracts import Contract
from .db import from_db, get_meta, set_meta, to_db, tx
from .evidence import EvidenceStore
from .validator import Validator

SECONDS = 120  # for all of it; a larger program's biggest functions are left out and counted
TOOL, CLI = "func.contract", "cli.behaviour"

# Made by the run that fills it, not by db.connect (as callgraph.py does): an older board is not written to.
SCHEMA = """CREATE TABLE IF NOT EXISTS specs(
    kind TEXT NOT NULL CHECK(kind IN ('func', 'cli')),
    addr INTEGER NOT NULL,
    name TEXT NOT NULL,
    ev TEXT NOT NULL,
    detail TEXT NOT NULL,
    PRIMARY KEY(kind, addr)
)"""
_LINE = re.compile(r"^(0x[0-9a-f]+): (.*)$")
_WORD = re.compile(r'"(?:[^"\\]|\\.)*"|(?<![\w`.@$-])[A-Za-z]+(?![\w.@$])')
# the words of the lines themselves: a program may have a function of the same name
_OURS = frozenset("""a about after also an and any argument arguments as asks at be branch by bytes call called calls capitals depends
directly end ends environment error exit first for free from function gives has help if in into is it itself jump kernel leaves line
lines main memory message more most named needs never no none not nothing of offsets on once only option or other output own pass
passes past point pointer program qword dword word byte read reads register result results return returned returns same set sets some
stack status stderr stdout tail takes test tests text than that the them then there they this through to too up used value values vary
way ways what when where whether which while with without write writes""".split())


_STRING = r'"(?:[^"\\]|\\.)*"'  # skipped: a program's text may say ", only when " too


def shorter(text: str, room: int) -> str:
    """The line with fewer of its conditions: each is needed, so what is left still holds."""
    if len(text) <= room:
        return text
    at = next((m.start() for m in re.finditer(_STRING + "|, only when ", text) if m[0][0] == ","), None)
    if at is None:
        return re.sub(r"^(v\d+ is ).*", r"\1a value too long to write out", text)
    head, sep, when = text[:at], ", only when ", text[at + len(", only when "):]
    depth, cuts = 0, []
    for m in re.finditer(_STRING + r"|[()]| and ", when):
        depth += {"(": 1, ")": -1}.get(m[0], 0)
        if m[0] == " and " and depth == 0:
            cuts.append(m.start())
    for k in reversed(cuts):
        if len(head) + len(sep) + k + 9 <= room:
            return f"{head}{sep}{when[:k]} and more"
    return f"{head}, only in some cases"


def claim(ev: str, line: str, who: str = "", at: bool = True, room: int = 400) -> dict | None:
    """One line of a record as a claim that cites it; None for a note without an address. at: whether the
    citation says the address too, which finds the record's first line for it (the quote finds any)."""
    m = _LINE.match(line)
    if m is None:
        return None
    who = f"{who}: " if who else ""
    return {"claim": who + shorter(m[2], room - len(who)), "kind": "behavior", "confidence": "high",
            "cites": [{"ev": ev, "quote": line[:300]} | ({"addr": m[1]} if at else {})]}


class _Shown:
    """Passes on the lines the validator accepts, and keeps the others."""

    def __init__(self, v: Validator, names: set[str] | frozenset = frozenset()):
        self.v, self.n, self.bad = v, 0, []
        self.names = {n for n in names if n.isalpha()} - _OURS

    def marked(self, text: str) -> str:
        """The program's own names in backquotes: the validator would take a function called parser, or a
        variable called filter, for what the claim says of the code. Names no word could be need none."""
        return _WORD.sub(lambda m: f"`{m[0]}`" if m[0] in self.names else m[0], text)

    def __call__(self, ev: str, record: list[str], lines: list[str], c: Contract | None = None) -> list[str]:
        # by address: the validator takes a name such as parse_line for a claim about the function's role
        out, who = [], f"sub_{c.lo:x}" if c else ""
        first = {ln.split(":", 1)[0]: ln for ln in reversed(record)}
        for line in lines:
            at = line.split(":", 1)[0]
            near = c is None or not line.startswith("0x") or c.lo <= int(at, 16) < c.hi  # else in a part moved away
            said = claim(ev, line, who, near and first.get(at) == line)
            if said is None:
                if line.startswith(";") and "\n" not in line:
                    out.append(line)  # a note of maid's own
                else:
                    self.n += 1
                    self.bad.append({"claim": line[:300], "errors": ["not one line of a record"]})
                continue
            self.n += 1
            put = self.marked(said["claim"])
            if len(put) > 400:
                said = claim(ev, line, who, bool("addr" in said["cites"][0]), 400 - (len(put) - len(said["claim"])))
                put = self.marked(said["claim"])
            got = self.v.check(said | {"claim": put})
            if got.ok:
                out.append(f"{at}: {said['claim'][len(who) + 2 if who else 0:]}")
            else:
                self.bad.append({"claim": said["claim"][:300], "errors": got.errors[:3]})
        return out


def build(con: sqlite3.Connection, b, seconds: float = SECONDS) -> dict:
    """Computes and stores it all; returns the counts (load() gives them back)."""
    return describe(con, b, seconds)[0]


def describe(con: sqlite3.Connection, b, seconds: float = SECONDS) -> tuple[dict, tuple]:
    """build(), and what it was built from: (program, contracts, behaviour), which explain.py goes on with."""
    t0 = time.monotonic()
    lib = set(getattr(b, "go_library", None) or getattr(b, "library", None) or ()) | _covered(con)
    p, cs = contracts.compute(b, t0 + 0.6 * seconds, lib)
    checked = replay.check_all(p, cs, t0 + 0.75 * seconds)
    wrong = {lo: r.wrong[0] for lo, r in checked.items() if r.wrong}
    good = [c for c in cs if c.lo not in wrong]
    out = outside.compute(b, p, good, t0 + 0.85 * seconds)
    store = EvidenceStore(con, b.sha256)
    shown = _Shown(Validator(store, b.known_names()), b.known_names())
    rows, count = [], Counter()
    rank = {f.lo: k for k, f in enumerate(p.order)}
    for c in sorted(good, key=lambda c: rank.get(c.lo, len(rank))):  # main first, then the smallest
        if c.lo in lib:
            continue
        if c.lines and time.monotonic() - t0 > 1.2 * seconds:
            c.lines, p.skipped[c.lo] = [], "out of time"
        if not c.lines:
            count["not read"] += 1
            continue
        count["part" if c.part_of is not None else "contract"] += 1
        r = checked.get(c.lo) or replay.Checked()
        ev = store.put(TOOL, contracts.VERSION, {"addr": c.lo}, "\n".join(c.lines), {**c.as_dict(), "paths": r.paths}, c.lo, c.hi)
        before = len(shown.bad)
        lines = shown(ev, c.lines, c.lines, c)
        gone = len(shown.bad) - before
        if gone:
            lines = [ln for ln in lines if not ln.startswith("; nothing is left out")]
            lines.append(f"; {gone} line{'s' if gone > 1 else ''} left out: maid's own check did not pass {'them' if gone > 1 else 'it'}")
            c.known = dict.fromkeys(c.known, False)
        count["full"] += c.full
        count["replayed"] += r.paths > 0
        rows.append(("func", c.lo, c.name, ev, {"hi": c.hi, "lines": lines, "known": c.known, "full": c.full, "paths": r.paths,
                                                "part_of": c.part_of}))
    if out.lines:
        ev = store.put(CLI, outside.VERSION, {}, "\n".join(out.lines), {"options": [x.names for x in out.options]})
        groups = [(t, shown(ev, out.lines, ls)) for t, ls in out.groups]
        rows.append(("cli", 0, "", ev, {"groups": [g for g in groups if g[1]]}))
    s = {"functions": sum(1 for c in cs if c.lo not in lib and c.part_of is None),
         "library": sum(1 for c in cs if c.lo in lib),
         "contracts": count["contract"], "full": count["full"], "replayed": count["replayed"],
         "paths": sum(r.paths for r in checked.values()), "not_read": count["not read"],
         "why_not": dict(Counter(w for lo, w in p.skipped.items() if lo not in lib)),
         "withheld": [f"{p.name(lo) or hex(lo)}: {w}"[:300] for lo, w in sorted(wrong.items()) if lo not in lib],
         "options": len(out.options), "options_explained": sum(1 for x in out.options if x.does),
         "options_with_help": sum(1 for x in out.options if x.help),
         # a denominator that is not maid's own: the options the program's help text names, and those of them with a line
         "options_in_help": len(out.named), "options_in_help_explained": len(out.named) - len(out.bare),
         "lines": shown.n, "rejected": shown.bad[:20], "n_rejected": len(shown.bad),
         "seconds": round(time.monotonic() - t0, 1)}
    with tx(con):
        con.execute(SCHEMA)
        con.execute("DELETE FROM specs")
        con.executemany("INSERT INTO specs(kind, addr, name, ev, detail) VALUES(?,?,?,?,?)",
                        [(k, to_db(a), n, ev, json.dumps(d)) for k, a, n, ev, d in rows])
        set_meta(con, "spec", json.dumps(s))
    return s, (p, good, out)


def line(s: dict) -> str:
    """The counts of build() in one line."""
    out = (f"contracts: {s['contracts']}/{s['functions']} functions, {s['full']} with nothing left out, {s['replayed']} also "
           "checked on single paths")
    if s["options"]:
        out += f" | options explained: {s['options_explained']}/{s['options']}"
    if s.get("options_in_help"):
        out += f" | of the {s['options_in_help']} options the program's help names: {s['options_in_help_explained']}"
    if s["withheld"] or s["n_rejected"]:
        out += f" | held back as rule mistakes: {len(s['withheld'])} contracts, {s['n_rejected']} lines"
    if s["why_not"]:
        out += " | not read: " + ", ".join(f"{n} ({why})" for why, n in sorted(s["why_not"].items()))
    return out + f" | {s['seconds']:.0f}s"


def _covered(con: sqlite3.Connection) -> set[int]:
    """Starts of the functions a library or generated-code task stands for."""
    q = """SELECT i.lo lo FROM inventory i JOIN tasks j ON j.kind IN ('junk', 'library') AND i.lo >= j.lo AND i.hi <= j.hi
           WHERE i.kind = 'func'"""
    return {from_db(r["lo"]) for r in con.execute(q)}


def load(con: sqlite3.Connection) -> dict | None:
    """What build() stored: {"counts", "behaviour": {"ev", "groups"} or None, "functions": [...]}; None for a
    run without it."""
    raw = get_meta(con, "spec")
    if raw is None or con.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='specs'").fetchone() is None:
        return None
    out: dict = {"counts": json.loads(raw), "behaviour": None, "functions": []}
    for r in con.execute("SELECT * FROM specs ORDER BY kind, addr"):
        d = json.loads(r["detail"])
        if r["kind"] == "cli":
            out["behaviour"] = {"ev": r["ev"], **d}
        else:
            out["functions"].append({"lo": from_db(r["addr"]), "name": r["name"], "ev": r["ev"], **d})
    return out
