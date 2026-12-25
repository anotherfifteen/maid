"""How many of the options a program's own text names are in its computed description, and how many of those say what
the option does.

    python bench/optioncheck.py prog.strip [other.strip ...] [--missing]

The report's coverage table counts options against those maid itself found, so one it does not find is not missed there.
Here the options are read from the printable strings of the file, by a rule of its own that shares nothing with
interface.py: an option at the start of a line of help ("  -v, --verbose  ..."), one in the brackets of a usage line
("[-cdrstv] [-o file]") and the letters of a getopt string. A string that only looks like one of these counts against
maid. An option is explained when the description has a line about what its branch runs or what its variable decides.
"""

from __future__ import annotations

import argparse
import multiprocessing
import os
import re
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "src"))
from maid import contracts, outside  # noqa: E402
from maid.binary import open_binary  # noqa: E402

TEXT = re.compile(rb"[\t\n\x1b\x20-\x7e]{4,}")
ONE = r"--[A-Za-z][\w-]*|-[A-Za-z0-9?@#](?![\w-])"
LINE = re.compile(rf"\s*((?:{ONE})(?:(?:\s*[,|/]\s*|\s+or\s+|\s)(?:{ONE}))*)(?=$|[\s,=\[<:])")
BRACKET = re.compile(r"\[\s*(-[A-Za-z0-9?-][^\]\[]*)")


def told(b) -> set[str]:
    """The options the file's own text names."""
    out: set[str] = set()
    for s in b.sections:
        if s.exec or s.nobits:
            continue
        for m in TEXT.finditer(bytes(b.read(s.addr, s.size))):
            text = m[0].decode()
            for line in text.split("\n"):
                line = re.sub(r"\x1b\[[0-9;]*m", "", line)
                if g := LINE.match(line):
                    if g[0].strip() != line.strip() or g[1].startswith("--") or len(line.strip()) > 2:
                        out |= set(re.findall(ONE, g[1]))
                for g in BRACKET.finditer(line):
                    if h := re.fullmatch(r"-([A-Za-z0-9]{2,})\s*", g[1]):
                        out |= {f"-{ch}" for ch in h[1]}
                    else:
                        out |= set(re.findall(rf"(?<![\w-])(?:{ONE})", g[1]))
    return out


def check(path: str) -> dict:
    b = open_binary(path)
    p, cs = contracts.compute(b)
    beh = outside.compute(b, p, [c for c in cs if c.words is not None])
    listed = {n.rstrip("=") for o in beh.options for n in o.names}
    explained = {n.rstrip("=") for o in beh.options if o.does or o.decides for n in o.names}
    want = told(b)
    return {"path": path, "told": sorted(want), "missing": sorted(want - listed), "unsaid": sorted(want & listed - explained), "listed": len(beh.options)}


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("binaries", nargs="+")
    ap.add_argument("--missing", action="store_true", help="name the options that are missing or not explained")
    a = ap.parse_args()
    n = found = said = 0
    with multiprocessing.Pool(min(len(a.binaries), os.cpu_count() or 1)) as pool:
        for r in pool.imap(check, a.binaries, chunksize=1):
            k = len(r["told"])
            n, found, said = n + k, found + k - len(r["missing"]), said + k - len(r["missing"]) - len(r["unsaid"])
            print(f"{os.path.basename(r['path'])}: {k} options in its text, {k - len(r['missing'])} listed, "
                  f"{k - len(r['missing']) - len(r['unsaid'])} explained ({r['listed']} in the description)", flush=True)
            if a.missing and (r["missing"] or r["unsaid"]):
                print(f"    missing: {' '.join(r['missing']) or '-'}; not explained: {' '.join(r['unsaid']) or '-'}")
    if n:
        print(f"\n{len(a.binaries)} files: {n} options in their texts, {found} listed ({found / n:.1%}), {said} explained ({said / n:.1%})")
    return 0


if __name__ == "__main__":
    sys.exit(main())
