"""The local knowledge base: functions maid has seen before, recognised with an abstain path.

Entries come from the user's own commands only (never from a model, never over MCP, never by
themselves, so a sample cannot write itself into the KB):

  maid kb add BINARY --library NAME [--version V]   every named function of a build with symbols
                                                     (FLIRT's idea: zlib, OpenSSL, a CRT)
  maid kb learn BINARY --run RUN_DB                    what a finished run found by signature
  maid feedback mark|import|accept                     an analyst's verdicts on claims (feedback.py),
                                                       each batch confirmed on the terminal

Each function is described by two independent views (BinRex: retrieval helps, but only when two
views agree; otherwise abstain and fall back to the call graph and xrefs):

  code     3-instruction shingles of normalised instructions: registers and small immediates
           kept, addresses, displacements and large immediates replaced, branch targets dropped,
           imported callees kept by name. Survives relinking and ASLR, not a different compiler.
  profile  what the function touches outside itself: imported callees, constants of at least
           0x100, and the text of the strings it references.

Each view becomes a 32-value MinHash; 8 bands of 4 values index the entries, so a lookup reads
a few candidates instead of the whole KB. A candidate is looked at only when BOTH estimated
similarities reach THRESHOLD (0.75) and the function has at least MIN_INSNS instructions and a
non-empty profile. Anything less is an abstention: nothing is shown to the model.

Similar code is not the same function: `encrypt` and `decrypt`, or `set2key` and `set3key`, pass both
views (docs/ACCURACY.md, "Knowledge-base matches"). So a candidate has one of two grades:

  same      equal digests (samecode.py): every instruction, constant, string and table, and everything
            it calls, is the same, and the entry's file proves that no table was cut short
            (column `sure`). Only this may back an identity, and only when the entry can be
            traced to the file and the maid that made it, and nothing contradicts its name.
  similar   both views agree, the digests differ or are not sure. Shown as a lead; a claim on it is a hypothesis.

Every change is a numbered revision with its origin (revision()); rows are never edited or deleted,
only retired by a later revision, so a run reads one revision from start to end and names it in its
report. The history commands (log, verify, undo, forget, conflicts, holdout) are in kbhistory.py.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import sqlite3
import struct
import sys
import time
from collections.abc import Iterator
from contextlib import contextmanager

from .names import base_name

OFF = "off"  # MAID_KB=off, --kb off: no knowledge base (what an evaluation uses)
HEAD = 1 << 62  # "as of now", for a lookup not tied to a revision
MAX_NAMES = 3  # the same code under more names than this is common code: it names nothing
THRESHOLD = 0.75
MIN_INSNS = 8
PERMS = 32
BANDS = 8
ROWS = PERMS // BANDS
_P = (1 << 61) - 1
_A = [int.from_bytes(hashlib.sha256(b"a%d" % i).digest()[:8], "little") % _P or 1 for i in range(PERMS)]
_B = [int.from_bytes(hashlib.sha256(b"b%d" % i).digest()[:8], "little") % _P for i in range(PERMS)]

HEX = re.compile(r"0x[0-9a-f]+")
TARGET = re.compile(r"\s+0x[0-9a-f]+(?:\s+<[^>]*>)?$")
IMPORT = re.compile(r"<([\w.$?@]+?)@(?:plt|got|iat|stub)>")
SCHEMA = """
CREATE TABLE IF NOT EXISTS entries(
  id INTEGER PRIMARY KEY, label TEXT NOT NULL, library TEXT, version TEXT, source TEXT NOT NULL,
  provenance TEXT NOT NULL, insns INTEGER NOT NULL, code BLOB NOT NULL, profile BLOB NOT NULL,
  key TEXT NOT NULL UNIQUE, added REAL NOT NULL, digest TEXT, sure INTEGER NOT NULL DEFAULT 0,
  rev INTEGER NOT NULL DEFAULT 0, retired INTEGER);
CREATE TABLE IF NOT EXISTS bands(view INTEGER NOT NULL, band INTEGER NOT NULL, h TEXT NOT NULL,
  entry INTEGER NOT NULL);
CREATE INDEX IF NOT EXISTS bands_h ON bands(view, band, h);
CREATE TABLE IF NOT EXISTS analyst(
  id INTEGER PRIMARY KEY, verdict TEXT NOT NULL, text TEXT NOT NULL, why TEXT NOT NULL, names TEXT NOT NULL,
  provenance TEXT NOT NULL, code BLOB NOT NULL, profile BLOB NOT NULL, key TEXT NOT NULL UNIQUE, added REAL NOT NULL,
  digest TEXT, sure INTEGER NOT NULL DEFAULT 0, rev INTEGER NOT NULL DEFAULT 0, retired INTEGER);
CREATE TABLE IF NOT EXISTS analyst_bands(view INTEGER NOT NULL, band INTEGER NOT NULL, h TEXT NOT NULL,
  row INTEGER NOT NULL);
CREATE INDEX IF NOT EXISTS analyst_bands_h ON analyst_bands(view, band, h);
CREATE TABLE IF NOT EXISTS holdout(
  id INTEGER PRIMARY KEY, sha256 TEXT NOT NULL, name TEXT NOT NULL, digests TEXT NOT NULL, key TEXT NOT NULL UNIQUE,
  rev INTEGER NOT NULL DEFAULT 0, retired INTEGER);
CREATE TABLE IF NOT EXISTS revisions(
  rev INTEGER PRIMARY KEY, time REAL NOT NULL, action TEXT NOT NULL, origin TEXT NOT NULL, added INTEGER NOT NULL,
  retired INTEGER NOT NULL, digest TEXT NOT NULL);
CREATE INDEX IF NOT EXISTS entries_rev ON entries(rev);
CREATE INDEX IF NOT EXISTS analyst_rev ON analyst(rev)
"""
# what each kind of row says: `retired`, the only field that changes, is left out, and so are the
# index over the views (bands) and `key`, which can be made again from the rest
CONTENT = {"entries": ("label", "library", "version", "source", "provenance", "insns", "code", "profile", "added",
                       "digest", "sure"),
           "analyst": ("verdict", "text", "why", "names", "provenance", "code", "profile", "added", "digest",
                       "sure"),
           "holdout": ("sha256", "name", "digests")}
LIVE = "rev <= ? AND (retired IS NULL OR retired > ?)"


class HeldOut(ValueError):
    """The facts are about a program kept aside to test maid with (maid kb holdout)."""


def path() -> str | None:
    """The knowledge base file; None when it is turned off."""
    p = os.environ.get("MAID_KB") or os.path.join(os.path.expanduser("~"), ".local", "share", "maid", "kb.sqlite")
    return None if p == OFF else p


def connect(p: str | None = None, create: bool = False) -> sqlite3.Connection | None:
    p = p or path()
    if p is None or p == OFF:
        if create:
            raise ValueError("the knowledge base is turned off (MAID_KB=off or --kb off): name a file with --kb")
        return None
    if not create and not os.path.exists(p):
        return None
    if not create and not os.access(p, os.W_OK):
        try:
            return _read_only(p)
        except sqlite3.Error as e:  # a write another maid left half done, which only a writer can undo
            print(f"maid: the knowledge base cannot be read here ({e}); going on without it", file=sys.stderr)
            return None
    os.makedirs(os.path.dirname(os.path.abspath(p)), exist_ok=True)
    con = sqlite3.connect(p, timeout=30)
    con.row_factory = sqlite3.Row
    _complete(con)
    return con


def _read_only(p: str) -> sqlite3.Connection:
    """A knowledge base this process may only read: an analysis under confinement (confine.py). One an
    older maid wrote is read into memory and completed there."""
    from urllib.parse import quote
    con = sqlite3.connect(f"file:{quote(os.path.abspath(p))}?mode=ro", uri=True, timeout=30)
    if not _is_complete(con):
        mem = sqlite3.connect(":memory:")
        con.backup(mem)
        con.close()
        con = mem
        con.row_factory = sqlite3.Row
        _complete(con)
    con.row_factory = sqlite3.Row
    return con


def _is_complete(con: sqlite3.Connection) -> bool:
    want = set(re.findall(r"CREATE TABLE IF NOT EXISTS (\w+)", SCHEMA))
    if not want <= {r[0] for r in con.execute("SELECT name FROM sqlite_master WHERE type = 'table'")}:
        return False
    if any("rev" not in {r[1] for r in con.execute(f"PRAGMA table_info({t})")} for t in CONTENT):
        return False
    return not any(con.execute(f"SELECT 1 FROM {t} WHERE rev = 0 LIMIT 1").fetchone() for t in CONTENT)


def _complete(con: sqlite3.Connection) -> None:
    """The schema, and a revision for the rows a maid without revisions wrote. Nothing says who wrote
    those or what their code's digest is, so they stay leads: `maid kb add` the build again to
    replace them."""
    if _is_complete(con):
        return
    con.execute("BEGIN IMMEDIATE")
    try:
        have = {r[0] for r in con.execute("SELECT name FROM sqlite_master WHERE type = 'table'")}
        for t in ("entries", "analyst"):
            if t in have and "rev" not in {r[1] for r in con.execute(f"PRAGMA table_info({t})")}:
                for col in ("digest TEXT", "sure INTEGER NOT NULL DEFAULT 0", "rev INTEGER NOT NULL DEFAULT 0",
                            "retired INTEGER"):
                    con.execute(f"ALTER TABLE {t} ADD COLUMN {col}")
        for stmt in SCHEMA.split(";"):
            con.execute(stmt)
        when = [con.execute(f"SELECT MAX(added) FROM {t} WHERE rev = 0").fetchone()[0] for t in ("entries", "analyst")]
        if any(w is not None for w in when):
            rev = _begin(con, "adopt", {"note": "written by a maid that kept no origin"}, max(w for w in when if w))
            for t in ("entries", "analyst"):
                con.execute(f"UPDATE {t} SET rev = ? WHERE rev = 0", (rev,))
            _end(con, rev)
        con.commit()
    except BaseException:
        con.rollback()
        raise


# ------------------------------------------------------------------------------------- revisions
def _canon(x) -> str:
    return json.dumps(x, sort_keys=True, separators=(",", ":"))


def row_hash(table: str, r: sqlite3.Row) -> str:
    return hashlib.sha256(_canon([table] + [r[c].hex() if isinstance(r[c], bytes) else r[c] for c in CONTENT[table]])
                          .encode()).hexdigest()


def rev_digest(con: sqlite3.Connection, r: sqlite3.Row, parent: str) -> tuple[str, int, int]:
    """(digest, rows added, rows retired) of one revision: a hash over the revision before it, what it
    says of itself, and every row it added or retired. So one digest names a whole knowledge base."""
    came, went = [], []
    for t in CONTENT:
        came += [row_hash(t, x) for x in con.execute(f"SELECT * FROM {t} WHERE rev = ?", (r["rev"],))]
        went += [row_hash(t, x) for x in con.execute(f"SELECT * FROM {t} WHERE retired = ?", (r["rev"],))]
    d = hashlib.sha256(_canon([parent, r["rev"], r["time"], r["action"], r["origin"], sorted(came), sorted(went)])
                       .encode()).hexdigest()
    return d, len(came), len(went)


def head(con: sqlite3.Connection) -> tuple[int, str]:
    """(number, digest) of the latest revision; (0, "") for an empty knowledge base."""
    r = con.execute("SELECT rev, digest FROM revisions ORDER BY rev DESC LIMIT 1").fetchone()
    return (r["rev"], r["digest"]) if r else (0, "")


def _begin(con: sqlite3.Connection, action: str, origin: dict, when: float) -> int:
    rev = head(con)[0] + 1
    con.execute("INSERT INTO revisions(rev, time, action, origin, added, retired, digest) VALUES(?,?,?,?,0,0,'')",
                (rev, when, action, _canon(origin)))
    return rev


def _end(con: sqlite3.Connection, rev: int) -> None:
    parent = con.execute("SELECT digest FROM revisions WHERE rev < ? ORDER BY rev DESC LIMIT 1", (rev,)).fetchone()
    d, came, went = rev_digest(con, con.execute("SELECT * FROM revisions WHERE rev = ?", (rev,)).fetchone(),
                               parent["digest"] if parent else "")
    if came or went:
        con.execute("UPDATE revisions SET added = ?, retired = ?, digest = ? WHERE rev = ?", (came, went, d, rev))
    else:  # nothing changed: no new number
        con.execute("DELETE FROM revisions WHERE rev = ?", (rev,))


@contextmanager
def revision(con: sqlite3.Connection, action: str, **origin) -> Iterator[int]:
    """One numbered change: all that is added or retired inside, or none of it. `origin` says where the
    facts come from (the file, the library, the run and its model); the maid that does it (version,
    commit, hash of its checking code) is added here. add() and add_verdict() refuse to work outside one, so no fact is
    stored without its origin."""
    from .pin import code
    con.execute("BEGIN IMMEDIATE")
    try:
        rev = _begin(con, action, {**{k: v for k, v in origin.items() if v is not None}, **code()}, time.time())
        yield rev
        _end(con, rev)
        con.commit()
    except BaseException:
        con.rollback()
        raise


def _current(con: sqlite3.Connection) -> int:
    r = con.execute("SELECT rev FROM revisions WHERE digest = ''").fetchone() if con.in_transaction else None
    if r is None:
        raise ValueError("a fact is added to the knowledge base inside kb.revision(), which records its origin")
    return r["rev"]


def retire(con: sqlite3.Connection, table: str, ids: list[int]) -> int:
    """Take rows out of use from the open revision on. They stay in the file, for its history."""
    rev = _current(con)
    return sum(con.execute(f"UPDATE {table} SET retired = ?, key = key || '#' || id WHERE id = ? AND retired IS NULL",
                           (rev, i)).rowcount for i in ids)


def pin(run: sqlite3.Connection, b) -> None:
    """Record which revision a run of the binary b reads (meta `kb`, the last item of the list): a later
    `kb learn` or verdict does not change what a run in progress is told, and the report can name
    what it knew. A resumed run goes on with its revision, or records the new one when that is gone.
    twins: the files in it that are this same program or a build of it (kbhistory.twins), so that grading can refuse."""
    from .db import get_meta, set_meta
    from .kbhistory import twins
    old = json.loads(get_meta(run, "kb") or "[]")
    con = connect()
    try:
        if con is None:
            now = {"off": True}
        elif old and at(con, old) != HEAD:
            return
        else:
            rev, digest = head(con)
            n = con.execute(f"SELECT COUNT(*) FROM entries WHERE {LIVE}", (rev, rev)).fetchone()[0]
            same = twins(con, b) if rev else {}
            now = {"rev": rev, "digest": digest, "entries": n, **({"twins": same} if same else {})}
    finally:
        if con is not None:
            con.close()
    if not old or old[-1] != now:
        set_meta(run, "kb", json.dumps([*old, now]))


def at(con: sqlite3.Connection, pins: list[dict]) -> int:
    """The revision a run reads, from its pins; HEAD when it has none or the file no longer holds it."""
    last = pins[-1] if pins else {}
    if "rev" not in last:
        return HEAD
    if last["rev"] == 0:
        return 0
    r = con.execute("SELECT digest FROM revisions WHERE rev = ?", (last["rev"],)).fetchone()
    return last["rev"] if r is not None and r["digest"] == last["digest"] else HEAD


def for_run(run: sqlite3.Connection) -> tuple[sqlite3.Connection, int] | None:
    """(the knowledge base, the revision to read) for a run, or None: it is off, or there is none."""
    from .db import get_meta
    pins = json.loads(get_meta(run, "kb") or "[]")
    if pins and pins[-1].get("off"):
        return None
    con = connect()
    return (con, at(con, pins)) if con is not None else None


# ------------------------------------------------------------------------------------ descriptions
def _norm(ins) -> str:
    imp = IMPORT.search(ins.text)
    if ins.flow in ("call", "jump", "cjump") and imp is None:
        return ins.mnemonic  # where a branch goes is layout, not code
    if imp:
        return f"{ins.mnemonic} {imp[1]}"
    text = ins.text.split("  ;")[0]
    return HEX.sub(lambda m: m[0] if int(m[0], 16) < 0x100 else "N", text)


def features(b, lo: int, hi: int) -> tuple[list[str], set[str], int]:
    """(code shingles, profile, instruction count) of the function at [lo, hi)."""
    insns = [i for i in b.decode(lo, hi) if not i.pad]
    norm = [_norm(i) for i in insns]
    code = [" | ".join(norm[k:k + 3]) for k in range(max(0, len(norm) - 2))]
    prof: set[str] = set()
    for i in insns:
        imp = IMPORT.search(i.text)
        if imp:
            prof.add("call:" + imp[1].lstrip("_"))
        for v in i.imms:
            # an address in the binary (a non-PIE build's vtable or string) is layout, not content
            if 0x100 <= v < (1 << 64) and v not in (0xffffffff, 0xffffffffffffffff) and (v < 0x100000 or b.section_for(v) is None):
                prof.add(f"const:{v:#x}")
        for r in i.refs:
            s = b.string_at(r)
            if s and len(s) >= 4:
                prof.add("str:" + s[:64])
    return code, prof, len(insns)


def minhash(items) -> tuple[int, ...]:
    hs = [int.from_bytes(hashlib.blake2b(x.encode(), digest_size=8).digest(), "little") for x in set(items)]
    if not hs:
        return tuple([_P] * PERMS)
    return tuple(min((a * h + bb) % _P for h in hs) for a, bb in zip(_A, _B))


def similarity(x: tuple[int, ...], y: tuple[int, ...]) -> float:
    if x[0] == _P or y[0] == _P:
        return 0.0
    return sum(1 for a, c in zip(x, y) if a == c) / PERMS


def _pack(mh) -> bytes:
    return struct.pack(f"<{PERMS}Q", *mh)


def _unpack(blob: bytes) -> tuple[int, ...]:
    return struct.unpack(f"<{PERMS}Q", blob)


def _bands(mh) -> list[str]:
    return [hashlib.blake2b(_pack(mh)[8 * ROWS * k:8 * ROWS * (k + 1)], digest_size=8).hexdigest()
            for k in range(BANDS)]


class Desc(tuple):
    """(code MinHash, profile MinHash, instructions, profile size) of one function, and its digest."""
    b = lo = None

    @classmethod
    def of(cls, b, lo: int, *values) -> Desc:
        d = cls(values)
        d.b, d.lo = b, lo
        return d

    @property
    def digest(self) -> str | None:
        """Equal only for the same code (samecode.py); computed when asked for, since most functions
        have no candidate to compare with."""
        return self.compared[0]

    @property
    def compared(self) -> tuple[str | None, bool]:
        """(the digest, whether the file it was read in proves that it covers all of the function's data)."""
        from .samecode import compared
        return compared(self.b, self.lo) if self.b is not None else (None, False)

    def is_row(self, provenance: dict) -> bool:
        """The very function a row was read in."""
        return self.b is not None and (provenance.get("sha256"), provenance.get("addr")) == (self.b.sha256, hex(self.lo))


def describe(b, lo: int, hi: int) -> Desc | None:
    """The two views of a function, or None when it is too small to know."""
    code, prof, n = features(b, lo, hi)
    if n < MIN_INSNS or not prof:
        return None
    return Desc.of(b, lo, minhash(code), minhash(prof), n, len(prof))


def describe_code(b, lo: int, hi: int) -> Desc | None:
    """describe() for a library pack: a function with no profile (no callee, large constant or
    string) is kept too, by its code view alone, when it has at least MIN_INSNS instructions. Its
    profile MinHash is empty, so lookup() (both views) never accepts it as an identity; only
    library_match() reads it, to say "library code", never which function."""
    code, prof, n = features(b, lo, hi)
    if n < MIN_INSNS or not code:
        return None
    return Desc.of(b, lo, minhash(code), minhash(prof), n, len(prof))


# ----------------------------------------------------------------------------------------- entries
def add(con: sqlite3.Connection, label: str, desc, library: str | None, version: str | None, source: str,
        provenance: dict, per_file: bool = True) -> bool:
    """One known function, inside a revision(). provenance: the sha256 of the file it was read in and its
    address there, and for a learned fact the note and evidence behind it. source: "symbols" (the
    name in a build with symbols), "analyst" (a name the analyst gave), "analysis" (what an earlier
    run found, a sentence). per_file: the same fact read in another file is another entry; not for a library
    pack, whose file is made anew each time. False when it is known already."""
    rev = _current(con)
    code, prof, n, _ = desc
    digest, sure = getattr(desc, "compared", (None, False))
    # the file is part of it: each one a fact was read in counts, and can be forgotten alone
    key = hashlib.sha256(_canon([_pack(code).hex(), _pack(prof).hex(), digest, sure, label, library, version, source,
                                 provenance.get("sha256") if per_file else None]).encode()).hexdigest()
    cur = con.execute("INSERT OR IGNORE INTO entries(label, library, version, source, provenance, insns, code, "
                      "profile, key, added, digest, sure, rev) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)",
                      (label, library, version, source, json.dumps(provenance), n, _pack(code), _pack(prof), key,
                       time.time(), digest, int(sure), rev))
    if not cur.rowcount:
        return False
    eid = cur.lastrowid
    con.executemany("INSERT INTO bands(view, band, h, entry) VALUES(?,?,?,?)",
                    [(v, k, h, eid) for v, mh in ((0, code), (1, prof)) if mh[0] != _P
                     for k, h in enumerate(_bands(mh))])
    return True


def library_match(con: sqlite3.Connection, b, lo: int, hi: int, at: int = HEAD) -> str | None:
    """The library (pack or `kb add --library` entry) whose code the function at [lo, hi) is, or
    None. With a profile, both views must reach THRESHOLD, as for an identity; without one, the
    code view must reach CODE_ONLY against an entry that has no profile either. libcode.py uses
    this to group library code into library tasks; it never names the function."""
    from .libcode import CODE_ONLY
    d = describe_code(b, lo, hi)
    if d is None:
        return None
    code, prof, _n, nprof = d
    ids: set[int] = set()
    for k, h in enumerate(_bands(code)):
        ids.update(r[0] for r in con.execute("SELECT entry FROM bands WHERE view=0 AND band=? AND h=?", (k, h)))
    for eid in sorted(ids):
        r = con.execute("SELECT library, version, code, profile FROM entries WHERE id=? AND library IS NOT NULL AND "
                        + LIVE, (eid, at, at)).fetchone()
        if r is None:
            continue
        ep = _unpack(r["profile"])
        sc = similarity(code, _unpack(r["code"]))
        if nprof and ep[0] != _P:
            ok = sc >= THRESHOLD and similarity(prof, ep) >= THRESHOLD
        else:
            ok = not nprof and ep[0] == _P and sc >= CODE_ONLY
        if ok:
            return " ".join(x for x in (r["library"], r["version"]) if x)
    return None


def _alike(con: sqlite3.Connection, table: str, desc, at: int) -> tuple[list[tuple[sqlite3.Row, float, float]], dict]:
    """(the rows in use at revision `at` that both views call similar, oldest first, with the two
    similarities; the best similarities seen)."""
    bands, col = ("bands", "entry") if table == "entries" else ("analyst_bands", "row")
    code, prof, _, _ = desc
    ids: set[int] = set()
    for v, mh in ((0, code), (1, prof)):
        for k, h in enumerate(_bands(mh)):
            ids.update(r[0] for r in con.execute(f"SELECT {col} FROM {bands} WHERE view=? AND band=? AND h=?", (v, k, h)))
    out, best = [], {"code": 0.0, "profile": 0.0}
    for i in sorted(ids):
        r = con.execute(f"SELECT * FROM {table} WHERE id = ? AND {LIVE}", (i, at, at)).fetchone()
        if r is None:
            continue
        sc, sp = similarity(code, _unpack(r["code"])), similarity(prof, _unpack(r["profile"]))
        if sc + sp > best["code"] + best["profile"]:
            best = {"code": sc, "profile": sp}
        if sc >= THRESHOLD and sp >= THRESHOLD:
            out.append((r, sc, sp))
    return out, best


def origin(con: sqlite3.Connection, r: sqlite3.Row) -> dict:
    """Where a row comes from: its own provenance and its revision's."""
    rv = con.execute("SELECT action, origin FROM revisions WHERE rev = ?", (r["rev"],)).fetchone()
    o = {**(json.loads(rv["origin"]) if rv else {}), **json.loads(r["provenance"])}
    return {**o, "by": rv["action"] if rv else None, "rev": r["rev"]}


def traceable(o: dict) -> bool:
    """The file the fact was read in, the place there and the maid that read it are all on record."""
    return all(o.get(k) for k in ("sha256", "addr", "by", "maid", "checks"))


def lookup(con: sqlite3.Connection, desc, limit: int = 3, at: int = HEAD) -> tuple[list[dict], dict]:
    """(what the knowledge base knows of this function, best scores seen). When any entry is the same
    code, only those count: a similar entry next to it is a sibling. One item per name:

      label, from      the name (or, source "analysis", what an earlier run found) and its libraries
      grade            "same" or "similar"
      names            every name the same code goes by; a claim may not pick one of several
      grounds          it may back an identity: the same code, a name, a traceable origin
      origin, shas     where the oldest entry comes from; the files the entries were read in"""
    hits, best = _alike(con, "entries", desc, at)
    if not hits:
        return [], best
    mine = getattr(desc, "digest", None)
    no_same, no_similar = refused(con, desc, at)
    same = [h for h in hits if mine and h[0]["digest"] == mine and base_name(h[0]["label"]) not in no_same
            and (h[0]["sure"] or desc.is_row(json.loads(h[0]["provenance"])))]
    use = same or [h for h in hits if base_name(h[0]["label"]) not in no_similar]
    groups: dict[tuple, list] = {}
    for h in use:
        found = h[0]["source"] == "analysis"
        groups.setdefault((found, h[0]["label"] if found else base_name(h[0]["label"])), []).append(h)
    names = sorted(k[1] for k in groups if not k[0])
    out = []
    for (found, _), hs in groups.items():
        rows = [r for r, _, _ in hs]
        o = [origin(con, r) for r in rows]
        source = next((s for s in ("analyst", "symbols") if any(r["source"] == s for r in rows)), rows[0]["source"])
        out.append({"label": min((r["label"] for r in rows if r["source"] == source), key=lambda x: (len(x), x)),
                    "from": sorted({" ".join(x for x in (r["library"], r["version"]) if x) for r in rows} - {""}),
                    "source": source, "grade": "same" if same else "similar",
                    "code": round(max(c for _, c, _ in hs), 2), "profile": round(max(p for _, _, p in hs), 2),
                    "names": [] if found else names, "origin": next((x for x in o if traceable(x)), o[0]),
                    "shas": sorted({x["sha256"] for x in o if x.get("sha256")}),
                    "grounds": bool(same) and not found and any(map(traceable, o))})
    if same and len(names) > MAX_NAMES:
        out = [m for m in out if m["source"] == "analysis"]
    out.sort(key=lambda m: (-(m["code"] + m["profile"]), m["source"] == "analysis", m["label"]))
    return out[:limit], best


def add_binary(con, b, library: str, version: str | None = None, code_only: bool = False,
               keep=None, by: str = "kb add") -> tuple[int, int]:
    """Every named function of a build with symbols, as one revision: (added, skipped as too small or
    duplicate). code_only: a library pack, which keeps functions with no profile too (describe_code).
    keep: a test on the name; a pack keeps only the library's functions, not its driver's."""
    from .inventory import inventory
    from .kbhistory import refuse_held_out
    from .samecode import FORM
    refuse_held_out(con, b)
    added = skipped = 0
    with revision(con, by, file=os.path.basename(b.path or ""), sha256=b.sha256, library=library, version=version):
        # what an older maid read in this same file has no digest, or one of another form: these replace it
        retire(con, "entries", [r["id"] for r in con.execute(
            "SELECT e.id FROM entries e JOIN revisions r ON r.rev = e.rev WHERE e.retired IS NULL AND e.source = 'symbols' "
            "AND (r.action = 'adopt' OR e.digest NOT LIKE ?) AND json_extract(e.provenance, '$.sha256') = ?",
            (FORM + "%", b.sha256))])
        for f in inventory(b):
            if f.kind != "func" or f.name.startswith("sub_") or "@" in f.name:
                continue
            if keep is not None and not keep(f.name):
                continue
            d = describe_code(b, f.lo, f.hi) if code_only else describe(b, f.lo, f.hi)
            if d is None or not add(con, f.name, d, library, version, "symbols", {"sha256": b.sha256, "addr": hex(f.lo)},
                                    per_file=not code_only):
                skipped += 1
                continue
            added += 1
    return added, skipped


# ----------------------------------------------------------------------------- the analyst's verdicts
def add_verdict(con: sqlite3.Connection, desc, verdict: str, text: str, why: str, names: list[str],
                provenance: dict) -> bool:
    """An analyst's verdict on a claim about the function `desc` describes (feedback.py), inside a
    revision(). A later lookup of a matching function shows it, and a "wrong" verdict on a claim
    naming `x` stops `x` being offered as that function's identity. Only feedback.apply calls this,
    after the user confirmed the batch on the terminal."""
    rev = _current(con)
    code, prof, _, _ = desc
    key = hashlib.sha256(_pack(code) + _pack(prof) + json.dumps([verdict, text, provenance], sort_keys=True)
                         .encode()).hexdigest()  # a later verdict on the same claim is a new row
    digest, sure = getattr(desc, "compared", (None, False))
    cur = con.execute("INSERT OR IGNORE INTO analyst(verdict, text, why, names, provenance, code, profile, key, added, "
                      "digest, sure, rev) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)",
                      (verdict, text, why, json.dumps(sorted(set(names))), json.dumps(provenance), _pack(code),
                       _pack(prof), key, time.time(), digest, int(sure), rev))
    if not cur.rowcount:
        return False
    rid = cur.lastrowid
    con.executemany("INSERT INTO analyst_bands(view, band, h, row) VALUES(?,?,?,?)",
                    [(v, k, h, rid) for v, mh in ((0, code), (1, prof)) for k, h in enumerate(_bands(mh))])
    return True


def verdicts(con: sqlite3.Connection, desc, at: int = HEAD) -> list[dict]:
    """The analyst's verdicts recorded on functions that match `desc` in both views, oldest first. grade:
    "same" code, "similar" (another function), or "unknown" (the verdict was stored before digests
    were). equal: the digests are equal, sure or not (samecode.py): enough to refuse something, not
    to prove it."""
    hits, _ = _alike(con, "analyst", desc, at)
    mine = getattr(desc, "digest", None) if hits else None
    out = []
    for r, _, _ in hits:
        o, equal = json.loads(r["provenance"]), bool(mine) and r["digest"] == mine
        out.append({"verdict": r["verdict"], "text": r["text"], "why": r["why"], "names": json.loads(r["names"]),
                    "provenance": o, "equal": equal,
                    "grade": "unknown" if not mine or not r["digest"] else
                             "same" if equal and (r["sure"] or desc.is_row(o)) else "similar"})
    return out


def refused(con: sqlite3.Connection, desc, at: int = HEAD) -> tuple[set[str], set[str]]:
    """The names the analyst's latest word says a matching function is not: (for an entry with the same
    code, for a similar one). Every verdict is read in order, so a later "right" (or a name the
    analyst gave) lifts an earlier "wrong". What the analyst said of a merely similar function does
    not refuse an entry with the same code: `decrypt` was wrong for `encrypt`, not for `decrypt`."""
    same: set[str] = set()
    similar: set[str] = set()
    for v in verdicts(con, desc, at):
        names = {base_name(n) for n in v["names"]}
        for out in (same, similar) if v["equal"] or v["grade"] == "unknown" else (similar,):
            if v["verdict"] == "wrong":
                out |= names
            elif v["verdict"] == "right":
                out -= names
    return same, similar
