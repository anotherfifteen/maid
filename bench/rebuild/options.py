#!/usr/bin/env python3
"""Option score: how many of a program's command-line options its maid report names.

    options.py truth                       the options each program's source spells out (printed)
    options.py score DIR [DIR ...]         per program: options named in DIR/<p>/report.md, and in its
                                           "Command-line interface" list

The truth is read from the pinned sources, not from the binary: a getopt option string (each
letter, as -x), the names of a `struct option` table (as --name), and every string literal that
looks like an option ("-c", "--width", "--style="). Options a program parses letter by letter in a
switch (xxhsum's short options) are not literals and are not counted; astyle compares its options
without their dashes, so it has no truth here. A report names an option when the exact token
appears in it (not followed by a letter, digit or dash). Real-tools bench, 2026-12-20: fix 3.

Never train on anything here: the programs are listed in bench/finetune/heldout.py.
"""

from __future__ import annotations

import json
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.join(HERE, "build", "src")
PROGRAMS = {  # program -> its argument-handling source files
    "jo": [os.path.join(SRC, "jo", "jo.c")],
    "cmark": [os.path.join(SRC, "cmark", "src", "main.c")],
    "xxhsum": [os.path.join(SRC, "xxhsum", "cli", "xxhsum.c")],
    "xq": [os.path.join(HERE, "real", "pugixml", "xq.cpp")],
    **{os.path.splitext(f)[0]: [os.path.join(HERE, "progs", f)]
       for f in sorted(os.listdir(os.path.join(HERE, "progs"))) if not f.startswith(".")},
}
LITERAL = re.compile(r'"(--?[A-Za-z0-9?][A-Za-z0-9_.-]{0,40}=?)"')
GETOPT = re.compile(r'getopt(?:_long(?:_only)?)?\s*\([^;]*?,\s*"([^"]+)"')
LONGOPT = re.compile(r'\{\s*"([A-Za-z0-9][A-Za-z0-9_-]*)"\s*,\s*(?:no_argument|required_argument|optional_argument|[012])')
SECTION = "Command-line interface, as the code shows it:"


def truth(p: str) -> list[str]:
    out: list[str] = []
    for path in PROGRAMS.get(p, []):
        if not os.path.exists(path):
            continue
        text = open(path, encoding="utf-8", errors="replace").read()
        for m in GETOPT.finditer(text):
            out += [f"-{ch}" for ch in m[1].lstrip("+-:") if ch != ":"]
        out += [f"--{m[1]}" for m in LONGOPT.finditer(text)]
        out += [m[1] for m in LITERAL.finditer(text) if len(m[1]) > 1 and m[1] not in ("--",)]
    return sorted(set(out))


def named(text: str, opt: str) -> bool:
    return re.search(r"(?<![A-Za-z0-9-])" + re.escape(opt) + r"(?![A-Za-z0-9-])", text) is not None


def section(md: str) -> str:
    i = md.find(SECTION)
    if i < 0:
        return ""
    j = md.find("\n\n", md.find("\n\n", i) + 2)
    return md[i:j if j > 0 else None]


def score(run: str) -> dict:
    rows = {}
    for p in PROGRAMS:
        want = truth(p)
        path = os.path.join(run, p, "report.md")
        if not want or not os.path.exists(path):
            continue
        md = open(path, encoding="utf-8", errors="replace").read()
        md_plain = md.replace("\\-", "-").replace("\\_", "_")
        sec = section(md_plain)
        rows[p] = {"options": len(want), "in_report": sum(named(md_plain, o) for o in want),
                   "in_interface": sum(named(sec, o) for o in want),
                   "missing": [o for o in want if not named(md_plain, o)]}
    return rows


def main(argv=None) -> None:
    argv = sys.argv[1:] if argv is None else argv
    if not argv or argv[0] not in ("truth", "score"):
        sys.exit(__doc__)
    if argv[0] == "truth":
        for p in PROGRAMS:
            t = truth(p)
            if t:
                print(f"{p}: {' '.join(t)}")
        return
    for run in argv[1:]:
        rows = score(run)
        print(f"== {run}")
        print("| program | options in source | named in report | in the interface list |")
        print("|---|---|---|---|")
        for p, r in rows.items():
            print(f"| {p} | {r['options']} | {r['in_report']} | {r['in_interface']} |")
        n = sum(r["options"] for r in rows.values())
        if n:
            print(f"| all | {n} | {sum(r['in_report'] for r in rows.values())} "
                  f"| {sum(r['in_interface'] for r in rows.values())} |")
        with open(os.path.join(run, "options-score.json"), "w") as f:
            json.dump(rows, f, indent=1)


if __name__ == "__main__":
    main()
