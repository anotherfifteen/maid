"""The knowledge base over time (kb.py): what a finished run may teach it, its revisions, where its
facts disagree, and which programs it must not know.

  maid kb learn BINARY --run DB   learn(): identities the run proved by signature, checked again on the file
  maid kb log | verify            every revision with its origin; whether the file still says what they recorded
  maid kb undo REV                retire what a revision added and bring back what it retired
  maid kb forget SHA256           retire all that was read in one file
  maid kb conflicts               the same code under several names; verdicts that contradict an entry
  maid kb holdout BINARY...       programs kept aside to test maid with: nothing about them is stored

The digests show an accidental or partial edit, and they let a report name the exact knowledge base
a run read. They do not stop someone who can write the file from writing a new history; what keeps a
sample out is that an analysis sees the file read-only (confine.py)."""

from __future__ import annotations

import json
import os
import re
import sqlite3
from collections.abc import Iterator

from . import kb
from .names import algorithms, base_name

TWIN = 0.5  # share of one program's functions another file must hold to be a build of it
LARGE = 5000  # functions; the digests of all of them in a larger program take minutes


# -------------------------------------------------------------------------------------- disagreement
def signatures(b, lo: int, hi: int) -> list:
    """The signature rules whose constants the function at [lo, hi) holds or refers to."""
    refs = {r for i in b.decode(lo, hi) for r in i.refs}
    return [r for r, a, _ in b.sig_hits() if lo <= a < hi or a in refs]


def contradictions(b, lo: int, hi: int, names: list[str]) -> list[str]:
    """What this file itself says against the names the knowledge base has for one of its functions."""
    from .inventory import function_starting
    out = []
    f = function_starting(b, lo)
    if f is not None and not f.name.startswith("sub_") and "@" not in f.name and base_name(f.name) not in names:
        out.append(f"this file's own symbol for the function is {f.name}")
    seen = " ".join(f"{r.name} {r.description}" for r in signatures(b, lo, hi) if not r.name.startswith("TEA_DELTA"))
    has, said = algorithms(seen), algorithms(" ".join(names))
    if has and said and not has & said:
        out.append(f"the signature scan finds constants of {', '.join(sorted(has))} in it")
    return out


def conflicts(con: sqlite3.Connection) -> list[str]:
    """Where the knowledge base disagrees with itself: the same code under names that are not one name, a
    name the analyst marked wrong on that code, a claim marked both right and wrong on it."""
    out = []
    live = f"digest IS NOT NULL AND {kb.LIVE}"  # an entry that is not sure is a lead, and leads may differ
    by: dict[str, dict[str, set[str]]] = {}
    for r in con.execute(f"SELECT digest, label, library, version, source FROM entries WHERE {live} AND sure "
                         "AND source != 'analysis' ORDER BY id", (kb.HEAD, kb.HEAD)):
        where = " ".join(x for x in (r["library"], r["version"]) if x) or r["source"]
        by.setdefault(r["digest"], {}).setdefault(base_name(r["label"]), set()).add(where)
    for d, names in by.items():
        if len(names) > 1:
            out.append(f"{d[:18]} has {len(names)} names: "
                       + "; ".join(f"{n} ({', '.join(sorted(w)[:3])})" for n, w in sorted(names.items())[:6]))
    word: dict[tuple[str, str], str] = {}
    refused: dict[str, set[str]] = {}
    for r in con.execute(f"SELECT digest, verdict, text, names FROM analyst WHERE {live} ORDER BY id",
                         (kb.HEAD, kb.HEAD)):
        if r["verdict"] not in ("right", "wrong"):
            continue
        k = (r["digest"], r["text"])
        if word.setdefault(k, r["verdict"]) != r["verdict"]:
            out.append(f"{r['digest'][:18]} marked {word[k]}, then {r['verdict']}: {r['text']}")
            word[k] = r["verdict"]
        named = {base_name(n) for n in json.loads(r["names"])}
        bad = refused.setdefault(r["digest"], set())
        bad.difference_update(named) if r["verdict"] == "right" else bad.update(named)
    for d, bad in refused.items():
        for n in sorted(bad & set(by.get(d, {}))):
            out.append(f"{d[:18]} is {n} by an entry, which the analyst marked wrong on this code (the entry is not used)")
    return out


# ------------------------------------------------------------------------------------------ learning
def _rests_on_kb(run: sqlite3.Connection, ev: str, seen: set[str]) -> bool:
    if ev in seen:
        return False
    seen.add(ev)
    r = run.execute("SELECT tool, derived_from FROM evidence WHERE ev_id = ?", (ev,)).fetchone()
    return r is not None and (r["tool"] == "kb.match"
                              or any(_rests_on_kb(run, x, seen) for x in json.loads(r["derived_from"] or "[]")))


def learn(con: sqlite3.Connection, run: sqlite3.Connection, b) -> dict:
    """What a finished run found functions to be, one entry per claim, as one revision. Only a claim that
    stands on its own: kept in the report, not marked wrong by the analyst, not resting on a
    knowledge-base match (or the base would confirm itself), and naming an algorithm whose constants
    are found in the function again here, in the file itself. A learned entry is an earlier finding to
    compare with; it never names a function (kb.lookup). Returns {learned, and what was left out}."""
    from . import feedback
    from .db import get_meta
    from .evidence import EvidenceStore
    from .recheck import content
    sha = get_meta(run, "sha256")
    if sha is None or sha != b.sha256:
        raise ValueError("the run belongs to another binary")
    refuse_held_out(con, b)
    out = {"learned": 0, "known": 0, "not kept": 0, "from the knowledge base": 0, "not found again": 0,
           "about this file only": 0, "conflict": 0}
    store = EvidenceStore(run, sha)
    wrong = {k for k, (ok, _) in feedback.grades(run).items() if not ok}
    kept = {(c["task"], c["claim"]["claim"]): c for c in feedback.claims(run) if c["kept"]}
    funcs = {r["id"] for r in run.execute("SELECT id FROM tasks WHERE kind = 'func'")}
    pins = json.loads(get_meta(run, "model_pin") or "{}")
    with kb.revision(con, "kb learn", sha256=sha, file=os.path.basename(b.path or ""), run={
            "models": {role: p.get("name") for role, p in pins.items()}, "status": get_meta(run, "status"),
            "code": json.loads(get_meta(run, "code") or "{}"), "kb": json.loads(get_meta(run, "kb") or "[]")}):
        for r in run.execute("SELECT ev_id FROM evidence WHERE tool = 'note.write' AND sha = ? ORDER BY created, ev_id",
                             (sha,)).fetchall():
            note = store.get(r["ev_id"])
            claim = note["result"] if isinstance(note["result"], dict) else {}
            text = claim.get("claim", "")
            task = (note["args"] or {}).get("task")
            c = kept.get((task, text))
            if claim.get("kind") != "identity" or task not in funcs:
                continue
            if c is None or (task, text) in wrong:
                out["not kept"] += 1
                continue
            if _rests_on_kb(run, r["ev_id"], set()):
                out["from the knowledge base"] += 1
                continue
            named = algorithms(text)
            found = signatures(b, c["lo"], c["hi"])
            if not any(s.name in text or named & algorithms(f"{s.name} {s.description}") for s in found):
                out["not found again"] += 1
                continue
            d = kb.describe(b, c["lo"], c["hi"])
            said = feedback.portable(text, c["func"])
            if d is None or said is None:
                out["about this file only"] += 1
                continue
            no = kb.refused(con, d)[0]
            old = [x["label"] for x in con.execute("SELECT label FROM entries WHERE digest = ? AND retired IS NULL",
                                                   (d.digest,)) if base_name(x["label"]) not in no]
            if named and any(a and not a & named for a in map(algorithms, old)):
                out["conflict"] += 1
                continue
            new = kb.add(con, said, d, None, None, "analysis", {
                "sha256": sha, "addr": hex(c["lo"]), "note": r["ev_id"], "note_hash": content(note),
                "evidence": {e: content(store.get(e)) for e in note["derived_from"]}, "claim": c["id"]})
            out["learned" if new else "known"] += 1
    return out


# ------------------------------------------------------------------------------------------- history
def log(con: sqlite3.Connection) -> Iterator[str]:
    import time
    for r in con.execute("SELECT * FROM revisions ORDER BY rev"):
        o = json.loads(r["origin"])
        about = " ".join(str(o[k]) for k in ("library", "version", "file") if o.get(k))
        sha = f" (sha256 {o['sha256'][:12]})" if o.get("sha256") else ""
        why = f" {o['note']}" if o.get("note") else ""
        yield (f"r{r['rev']:<4} {time.strftime('%Y-%m-%d %H:%M', time.gmtime(r['time']))}  {r['action']:<10} "
               f"+{r['added']} -{r['retired']}  {about}{sha}{why}  [{r['digest'][:12]}]")


def verify(con: sqlite3.Connection) -> list[str]:
    """What no longer agrees with the recorded history; nothing when it is whole."""
    bad, parent, want = [], "", 1
    for r in con.execute("SELECT * FROM revisions ORDER BY rev").fetchall():
        if r["rev"] != want:
            bad.append(f"revision {want} is missing")
        d, came, went = kb.rev_digest(con, r, parent)
        if d != r["digest"] or (came, went) != (r["added"], r["retired"]):
            bad.append(f"revision {r['rev']} ({r['action']}) says it added {r['added']} and retired {r['retired']} "
                       f"facts; the file holds {came} and {went}, or their content or the history before them changed")
        parent, want = r["digest"], r["rev"] + 1
    last = want - 1
    for t in kb.CONTENT:
        n = con.execute(f"SELECT COUNT(*) FROM {t} WHERE rev > ? OR retired > ?", (last, last)).fetchone()[0]
        if n:
            bad.append(f"{n} rows of {t} belong to no revision")
    return bad


def _copy(con: sqlite3.Connection, table: str, i: int, rev: int) -> None:
    """A retired row in use again: a copy, so that the revisions between still read as they did."""
    cols = ", ".join(kb.CONTENT[table])
    new = con.execute(f"INSERT INTO {table}({cols}, key, rev) SELECT {cols}, substr(key, 1, instr(key || '#', '#') - 1), ? "
                      f"FROM {table} WHERE id = ?", (rev, i)).lastrowid
    for bands, col in (("bands", "entry"),) if table == "entries" else (("analyst_bands", "row"),) if table == "analyst" else ():
        con.execute(f"INSERT INTO {bands}(view, band, h, {col}) SELECT view, band, h, ? FROM {bands} WHERE {col} = ?",
                    (new, i))


def undo(con: sqlite3.Connection, rev: int) -> tuple[int, int, int]:
    """(facts retired, facts brought back, facts left out because their program is held out)."""
    if con.execute("SELECT 1 FROM revisions WHERE rev = ?", (rev,)).fetchone() is None:
        raise ValueError(f"there is no revision {rev} (maid kb log lists them)")
    gone = back = kept = 0
    with kb.revision(con, "kb undo", note=f"of r{rev}") as now:
        for t in kb.CONTENT:
            gone += kb.retire(con, t, [r["id"] for r in con.execute(
                f"SELECT id FROM {t} WHERE rev = ? AND retired IS NULL", (rev,))])
        held: set[str] = set()
        for t in ("holdout", "entries", "analyst"):
            for r in con.execute(f"SELECT * FROM {t} WHERE retired = ?", (rev,)).fetchall():
                if con.execute(f"SELECT 1 FROM {t} WHERE key = ?", (r["key"].split("#")[0],)).fetchone() is not None:
                    continue
                if t != "holdout" and json.loads(r["provenance"]).get("sha256") in held:
                    kept += 1
                    continue
                _copy(con, t, r["id"], now)
                back += 1
            if t == "holdout":  # which programs are held out after this undo
                held = _held_files(con)
    return gone, back, kept


def _held_files(con: sqlite3.Connection) -> set[str]:
    """The files, in use or retired, that are a held-out program or a build that shares half of its functions."""
    out: set[str] = set()
    live = con.execute(f"SELECT sha256, digests FROM holdout WHERE {kb.LIVE}", (kb.HEAD, kb.HEAD)).fetchall()
    by: dict[str, set[str]] = {}
    for t in ("entries", "analyst") if live else ():
        for r in con.execute(f"SELECT digest, json_extract(provenance, '$.sha256') s FROM {t}"):
            by.setdefault(r["s"] or "", set()).add(r["digest"])
    for h in live:
        theirs = set(json.loads(h["digests"]))
        out |= {h["sha256"]} | {s for s, got in by.items() if s and theirs and len(got & theirs) >= TWIN * len(theirs)}
    return out


def forget(con: sqlite3.Connection, sha: str) -> int:
    """Retire every fact read in the file with this sha256 (at least 8 digits of it)."""
    sha = sha.lower()
    if not re.fullmatch(r"[0-9a-f]{8,64}", sha):
        raise ValueError("kb forget takes a file's sha256, or its first 8 or more digits")
    if len({r[0] for t in ("entries", "analyst") for r in con.execute(
            f"SELECT DISTINCT json_extract(provenance, '$.sha256') FROM {t} WHERE retired IS NULL AND "
            "json_extract(provenance, '$.sha256') LIKE ?", (sha + "%",))}) > 1:
        raise ValueError(f"{sha} is the start of more than one file's sha256: give more digits")
    with kb.revision(con, "kb forget", sha256=sha):
        return sum(kb.retire(con, t, [r["id"] for r in con.execute(
            f"SELECT id FROM {t} WHERE retired IS NULL AND json_extract(provenance, '$.sha256') LIKE ?", (sha + "%",))])
            for t in ("entries", "analyst"))


# ------------------------------------------------------------------------------- held-out programs
def _digests(b) -> set[str]:
    """The digests of the functions a knowledge base could hold."""
    from .inventory import inventory
    from .samecode import digest
    return {digest(b, f.lo) for f in inventory(b) if f.kind == "func" and _knowable(b, f)} - {None}


def _knowable(b, f) -> bool:
    """kb.describe takes the function."""
    _, prof, n = kb.features(b, f.lo, f.hi)
    return n >= kb.MIN_INSNS and bool(prof)


def _far_larger(b, rows: int) -> bool:
    """A large program of which a file with this many facts can't be a build: by far too few functions. A
    knowledge base could hold about as many as a sample of 500 says."""
    from .inventory import inventory
    funcs = [f for f in inventory(b) if f.kind == "func"]
    if len(funcs) <= LARGE:
        return False
    some = funcs[::len(funcs) // 500 + 1]
    return rows < TWIN / 2 * sum(_knowable(b, f) for f in some) * len(funcs) / len(some)


def twins(con: sqlite3.Connection, b) -> dict[str, str]:
    """sha256 -> how much, for each file the knowledge base read that is this program: the file itself or
    a build that shares at least half of its functions."""
    by: dict[str, list[str | None]] = {}
    for t in ("entries", "analyst"):
        for r in con.execute(f"SELECT digest, json_extract(provenance, '$.sha256') s FROM {t} WHERE retired IS NULL"):
            if r["s"]:
                by.setdefault(r["s"], []).append(r["digest"])
    out = {b.sha256: f"{len(by.pop(b.sha256))} facts read in this very file"} if b.sha256 in by else {}
    if not by or _far_larger(b, max(map(len, by.values()))):
        return out
    ds = _digests(b)
    return out | {s: f"{len(ds.intersection(got))} of the program's {len(ds)} functions" for s, got in by.items()
                  if ds and len(ds.intersection(got)) >= TWIN * len(ds)}


def hold_out(con: sqlite3.Connection, b) -> str:
    """Keep a program aside for testing maid. Facts read in it, or in a build that shares half of its
    functions, are refused from now on, and those stored already are retired."""
    ds = _digests(b)
    same = {*twins(con, b), b.sha256}
    with kb.revision(con, "kb holdout", file=os.path.basename(b.path or ""), sha256=b.sha256) as rev:
        con.execute("INSERT OR IGNORE INTO holdout(sha256, name, digests, key, rev) VALUES(?,?,?,?,?)",
                    (b.sha256, os.path.basename(b.path or ""), json.dumps(sorted(ds)), b.sha256, rev))
        n = sum(kb.retire(con, t, [r["id"] for r in con.execute(
            f"SELECT id FROM {t} WHERE retired IS NULL AND json_extract(provenance, '$.sha256') = ?", (sha,))])
            for t in ("entries", "analyst") for sha in same)
    return f"{os.path.basename(b.path or '')}: held out ({len(ds)} functions); {n} facts about it retired"


def refuse_held_out(con: sqlite3.Connection, b) -> None:
    held = con.execute(f"SELECT sha256, name, digests FROM holdout WHERE {kb.LIVE}", (kb.HEAD, kb.HEAD)).fetchall()
    if not held:
        return
    mine = None
    for r in held:
        same = r["sha256"] == b.sha256
        if not same:
            mine = _digests(b) if mine is None else mine
            theirs = set(json.loads(r["digests"]))
            same = bool(theirs) and len(theirs & mine) >= TWIN * len(theirs)
        if same:
            raise kb.HeldOut(f"{os.path.basename(b.path or '') or b.sha256[:12]} is {r['name']} or another build of it, "
                             "which is held out to test maid with: the knowledge base must not know it "
                             "(maid kb log, maid kb undo to change that)")


# ------------------------------------------------------------------- what a graded run was told
def told(run: sqlite3.Connection) -> tuple[str | None, set[int]]:
    """How the knowledge base touched a run whose claims are to be graded: (why the whole run cannot be
    graded, the function addresses whose claims cannot be). A run that was handed names read in the
    same program, or an earlier finding on the same or similar code, repeats an answer instead of giving one."""
    from .db import from_db, get_meta
    own = get_meta(run, "sha256")
    known = {from_db(r["lo"]) for r in run.execute("SELECT lo, result FROM evidence WHERE tool = 'kb.match' AND lo IS "
                                                   "NOT NULL")
             if any("analyst" in m or m.get("source") in ("analysis", "analyst") or own in (m.get("shas") or [])
                    for m in json.loads(r["result"]) or [])}
    for p in json.loads(get_meta(run, "kb") or "[]"):
        for sha, share in (p.get("twins") or {}).items():
            return f"the knowledge base it read holds {share} (sha256 {sha[:12]})", known
    return None, known
