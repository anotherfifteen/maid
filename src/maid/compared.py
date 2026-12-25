"""What `maid compare` found, kept with a run: one record per function, cited like any other evidence."""

from __future__ import annotations

import hashlib
import sqlite3
import time

from .db import from_db, to_db, tx
from .evidence import EvidenceStore

TOOL = "compare.run"
SCHEMA = """CREATE TABLE IF NOT EXISTS compared(
    addr INTEGER PRIMARY KEY,
    name TEXT NOT NULL,
    verdict TEXT NOT NULL,
    ev TEXT NOT NULL,
    created REAL NOT NULL
)"""


def store(con: sqlite3.Connection, sha: str, report, source: str, name: str, hi: int, version: str) -> str:
    """Keep a comparison as evidence, with the source it was made with; the latest one of a function stands."""
    digest = hashlib.sha256(source.encode("utf-8", "surrogatepass")).hexdigest()
    text = "\n".join([*report.lines(), f"; the reconstruction has sha256 {digest}, compiled by {report.compiler}"])
    ev = EvidenceStore(con, sha).put(TOOL, version, {"function": report.lo, "source": digest}, text,
                                     {**report.as_dict(), "source": source}, report.lo, hi)
    with tx(con):
        con.execute(SCHEMA)
        con.execute("INSERT OR REPLACE INTO compared VALUES(?,?,?,?,?)", (to_db(report.lo), name, report.kind, ev, time.time()))
    return ev


def load(con: sqlite3.Connection) -> list[dict]:
    """The comparisons of a run, by address: lo, name, verdict, ev and the record's lines."""
    if con.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='compared'").fetchone() is None:
        return []
    out = []
    for r in con.execute("SELECT c.*, e.text text FROM compared c JOIN evidence e ON e.ev_id = c.ev ORDER BY c.addr").fetchall():
        out.append({"lo": from_db(r["addr"]), "name": r["name"], "verdict": r["verdict"], "ev": r["ev"],
                    "lines": r["text"].split("\n")})
    return sorted(out, key=lambda d: d["lo"])
