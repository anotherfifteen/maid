#!/usr/bin/env python3
"""How often a knowledge-base match gives a function the name it has in the source.

  python bench/kbmatch/match.py --known DIR/zlib.new-O2.so ... --ask DIR/zlib.old-O3.so ...

Every file is a build with symbols; its library is the file name up to the first dot. The files after
--known fill a knowledge base in a temporary folder (kb.add_binary, as `maid kb add` does), and every
named function of the files after --ask is looked up in it (kb.lookup, as a run does), its name used only
to mark the answer. That is done twice: with the whole knowledge base, and with the right function
taken out of it, which is where a match has to abstain or name a sibling. Symbols do not
reach the digest: --strip checks that by asking about a stripped copy at the same addresses.
"""

import argparse
import collections
import os
import subprocess
import sys
import tempfile
import zlib
from concurrent.futures import ProcessPoolExecutor

from maid import kb
from maid.binary import Binary
from maid.inventory import inventory
from maid.names import base_name


def library(path: str) -> str:
    return os.path.basename(path).split(".")[0]


def half(name: str) -> int:
    return zlib.crc32(base_name(name).encode()) & 1


def ask(job) -> tuple[collections.Counter, set]:
    """(how one file's lookups ended in one knowledge base, the wrong names the same code was given)."""
    path, kb_path, only, strip = job
    b = Binary(path)
    funcs = [f for f in inventory(b) if f.kind == "func" and not f.name.startswith("sub_") and "@" not in f.name]
    if strip:
        with tempfile.NamedTemporaryFile() as t:
            subprocess.run(["strip", "-o", t.name, path], check=True)
            b = Binary(t.name)
    con = kb.connect(kb_path)
    got, wrong = collections.Counter(), set()
    for f in funcs:
        if only is not None and half(f.name) != only:
            continue
        d = kb.describe(b, f.lo, f.hi)
        if d is None:
            continue
        found = kb.lookup(con, d, 1 << 10)[0]
        if not found:
            got["no match"] += 1
            continue
        names = {base_name(m["label"]) for m in found}
        ok = base_name(f.name) in names and any(x.split()[0] == library(path) for m in found for x in m["from"])
        got[f"{found[0]['grade']}, {'one name' if len(names) == 1 else 'several names'}", "right" if ok else "wrong"] += 1
        if found[0]["grade"] == "same" and not ok:
            wrong.add((library(path), f.name, min(names)))
    return got, wrong


def main() -> int:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--known", nargs="+", required=True)
    p.add_argument("--ask", nargs="+", required=True)
    p.add_argument("--strip", action="store_true")
    p.add_argument("--jobs", type=int, default=os.cpu_count())
    args = p.parse_args()
    with tempfile.TemporaryDirectory() as d, ProcessPoolExecutor(args.jobs) as pool:
        paths = [os.path.join(d, f"{n}.sqlite") for n in ("whole", "without0", "without1")]
        con = kb.connect(paths[0], create=True)
        for x in args.known:
            print(f"{x}: {kb.add_binary(con, Binary(x), library(x))[0]} functions", file=sys.stderr)
        for side in (0, 1):
            other = kb.connect(paths[side + 1], create=True)
            con.backup(other)
            with kb.revision(other, "bench"):
                kb.retire(other, "entries", [r["id"] for r in other.execute("SELECT id, label FROM entries")
                                             if half(r["label"]) == side])
            other.close()
        con.close()
        for title, jobs in (("the right function is known", [(x, paths[0], None, args.strip) for x in args.ask]),
                            ("the right function is not known", [(x, paths[s + 1], s, args.strip) for x in args.ask
                                                                 for s in (0, 1)])):
            total, wrong = collections.Counter(), set()
            for got, bad in pool.map(ask, jobs):
                total += got
                wrong |= bad
            print(f"\n{title}\n  no match: {total['no match']}")
            for k in sorted({k[0] for k in total if k != "no match"}):
                r, w = total[k, "right"], total[k, "wrong"]
                print(f"  {k}: {r} of {r + w} right" if title.endswith("is known") else f"  {k}: {r + w}")
            for lib, name, said in sorted(wrong):
                print(f"    the same code: {lib} {name} was called {said}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
