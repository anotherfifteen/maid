"""How often a computed contract (src/maid/contracts.py) agrees with the source: a build with debug
information says how many arguments each function has, which of them are pointers and whether it returns
anything. Prints one line per binary and the disagreements.

    python bench/contractcheck.py prog.full [other.full ...] [--show 20] [--stripped .strip]

With --stripped the contracts are computed from a stripped copy next to each (prog.full -> prog.strip), as maid
meets most programs, and only the comparison reads the debug information.

Only facts the contract states are counted: a function whose contract says it may take more arguments is
not wrong about their number. An optimizing compiler drops arguments nobody reads and turns a pointer into
the value behind it; such functions carry another name in the symbol table (.constprop, .isra, .part) and
are left out.
"""

from __future__ import annotations

import argparse
import multiprocessing
import os
import re
import sys
import time
from collections import Counter

from elftools.elf.elffile import ELFFile

from maid import contracts
from maid.binary import open_binary


def source(path: str) -> dict[int, dict]:
    """Start of each function -> {name, args: [kind], result: kind or None}."""
    out = {}
    with open(path, "rb") as fh:
        elf = ELFFile(fh)
        if not elf.has_dwarf_info():
            return out
        dw = elf.get_dwarf_info()
        for cu in dw.iter_CUs():
            dies = {d.offset: d for d in cu.iter_DIEs()}

            def kind(d) -> str | None:
                for _ in range(20):
                    a = d.attributes.get("DW_AT_type")
                    if a is None:
                        return None
                    d = dies.get(a.value + (cu.cu_offset if a.form != "DW_FORM_ref_addr" else 0))
                    if d is None:
                        return "?"
                    if d.tag in ("DW_TAG_pointer_type", "DW_TAG_reference_type", "DW_TAG_rvalue_reference_type"):
                        return "pointer"
                    if d.tag == "DW_TAG_base_type":
                        return "float" if d.attributes["DW_AT_encoding"].value == 4 else "number"
                    if d.tag == "DW_TAG_enumeration_type":
                        return "number"
                    if d.tag in ("DW_TAG_structure_type", "DW_TAG_class_type", "DW_TAG_union_type", "DW_TAG_array_type"):
                        return "struct"
                return "?"

            for d in dies.values():
                if d.tag != "DW_TAG_subprogram" or "DW_AT_low_pc" not in d.attributes:
                    continue
                o, typed = d, d if "DW_AT_type" in d.attributes else None
                while "DW_AT_abstract_origin" in o.attributes or "DW_AT_specification" in o.attributes:
                    a = o.attributes.get("DW_AT_abstract_origin") or o.attributes["DW_AT_specification"]
                    o = dies.get(a.value + (cu.cu_offset if a.form != "DW_FORM_ref_addr" else 0))
                    if o is None:
                        break
                    typed = typed or (o if "DW_AT_type" in o.attributes else None)
                if o is None or "DW_AT_name" not in o.attributes:
                    continue
                kids = list(o.iter_children())
                out[d.attributes["DW_AT_low_pc"].value] = {
                    "name": o.attributes["DW_AT_name"].value.decode(), "result": kind(typed) if typed else None,
                    "args": [kind(k) for k in kids if k.tag == "DW_TAG_formal_parameter"],
                    "more": any(k.tag == "DW_TAG_unspecified_parameters" for k in kids),
                    "noreturn": "DW_AT_noreturn" in o.attributes}
    return out


def check(job: tuple[str, str | None]) -> tuple[Counter, list[str]]:
    path, stripped = job
    named = open_binary(path)
    b = open_binary(os.path.splitext(path)[0] + stripped) if stripped else named
    _, cs = contracts.compute(b, time.monotonic() + 60)
    src = source(path)
    n, bad = Counter(), []

    def score(what: str, ok: bool, text: str) -> None:
        n[what, ok] += 1
        if not ok:
            bad.append(f"{what}: {text}")

    for c in cs:
        s = src.get(c.lo)
        if s is None or re.search(r"\.(constprop|isra|part|cold)", named.name_of(c.lo) or c.name) or c.part_of is not None:
            continue
        c.name = s["name"]
        n["functions"] += 1
        n["full"] += c.full
        if not c.inputs:
            continue
        first = c.inputs[0]
        if "struct" not in s["args"] + [s["result"]] and "?" not in s["args"]:  # a struct result is a hidden first argument
            whole = [a for a in s["args"] if a != "float"]
            m = re.search(r"takes (at least )?(\d+|no) ", first)
            if m and not m[1] and "number after" not in first:
                k = 0 if m[2] == "no" else int(m[2])
                # an argument the function never reads leaves nothing in the code
                score("arguments", k == len(whole), f"{c.name}: contract {k}, source {len(whole)}") if k >= len(whole) else \
                    n.update(["fewer arguments (unread)"])
            if s["more"] or "any number" in first:
                score("takes any number", s["more"] == ("any number" in first), f"{c.name}: {first}")
            for ln in c.inputs[1:]:
                m = re.search(r"arg(\d+) is used as an address", ln)
                if m and int(m[1]) <= len(whole):
                    score("pointer", whole[int(m[1]) - 1] == "pointer", f"{c.name}: {ln}")
        text = " ".join(c.outputs)
        if "never returns" in text:
            n["never returns", "said"] += 1
        elif s["result"] == "struct":  # a small one comes back in registers, a larger one through a hidden argument
            pass
        elif re.search(r": returns ", text):
            score("returns a value", s["result"] not in (None, "float"), f"{c.name}: {[o for o in c.outputs if 'returns ' in o][:2]}")
        elif "sets no result" in text:
            score("returns nothing", s["result"] in (None, "float"), f"{c.name}: source returns a {s['result']}")
    return n, bad


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("binaries", nargs="+")
    ap.add_argument("--show", type=int, default=20)
    ap.add_argument("--stripped", metavar="EXT", help="compute from the stripped copy with this ending")
    a = ap.parse_args()
    total: Counter = Counter()
    with multiprocessing.Pool(min(len(a.binaries), os.cpu_count() or 1)) as pool:
        rows = pool.map(check, [(path, a.stripped) for path in a.binaries], chunksize=1)
    for path, (n, bad) in zip(a.binaries, rows):
        total += n
        print(f"{path}: {n['functions']} functions, {n['full']} full contracts")
        for t in bad[:a.show]:
            print("   ", t[:260])
    print("\nagreement with the source:")
    for what in sorted({k[0] for k in total if isinstance(k, tuple) and k[1] in (True, False)}):
        y, x = total[what, True], total[what, False]
        print(f"  {what}: {y} of {y + x}")
    print(f"  {total['functions']} functions, {total['full']} full")
    return 0


if __name__ == "__main__":
    sys.exit(main())
