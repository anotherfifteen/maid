"""Do the lines about options hold? Random programs, written here, compiled, and run with and without each option.

    python bench/optionfuzz.py [FIRST] [LAST] [--cc gcc,clang] [--keep DIR]

Each seed gives a small C program: a getopt loop whose options set, count, flip and copy a few variables (in memory, in
registers, with bits that options share, with branches that run on into the next), then prints that hang on them. The
program is stripped, maid describes it, and what it says is held against what the program prints when it gets one option:

    with -x: call puts("w1")      wrong when w1 is printed without any option
    not with -x: call puts("w1")  wrong when w1 is printed with -x
    changed by -x: ... is given "w1" as argument 1, not "e1"   wrong unless each is printed as it says

Where the line gives no condition besides the end of the options, and the text is not printed at all, a condition was
left out. A line may do that ("there may be others"), so these are counted apart. "Told" is the share of the texts an
option brings or stops that some line about it names. The programs are random: they have no fixed list to fit."""
from __future__ import annotations

import argparse
import itertools
import os
import random
import re
import subprocess
import sys
import tempfile
from concurrent.futures import ProcessPoolExecutor

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "src"))
from maid import contracts, outside
from maid.binary import open_binary

LEVELS = ("O0", "O1", "O2", "Os")


def program(r: random.Random) -> tuple[str, str]:
    """(the C source, the option letters)."""
    letters = "".join(r.sample("abcdefgijklmnopqrstuwxyz", r.randint(3, 9)))
    vs = [(f"v{i}", r.choice(["int", "int", "unsigned", "char", "long"]), r.choice([0, 0, 0, 1, 3]),
           r.choice(["", "static ", "local", "local"])) for i in range(r.randint(2, 5))]
    if r.random() < .5:
        vs = [(n, t, v, "local") for n, t, v, _ in vs]
    bits = {v[0] for v in vs if r.random() < .4}
    name = lambda: r.choice(vs)[0]

    def change() -> str:
        v = name()
        if v in bits:
            return f"{v} |= {1 << r.randint(0, 6)};" if r.random() < .67 else f"{v} &= ~{1 << r.randint(0, 2)};"
        return r.choice([f"{v} = {r.randint(0, 5)};", f"{v} = {r.randint(1, 3)};", f"{v}++;", f"{v} = !{v};", f"{v} = {name()};",
                         f"{v} += {r.randint(1, 4)};", f"if ({name()}) {v} = {r.randint(0, 5)};"])

    def test() -> str:
        v = name()
        if v in bits:
            return r.choice([f"({v} & {1 << r.randint(0, 6)})", f"!({v} & {1 << r.randint(0, 6)})", v])
        return r.choice([v, f"!{v}", f"{v} == {r.randint(0, 5)}", f"{v} > {r.randint(0, 3)}", f"{v} != {r.randint(0, 3)}"])

    cases = [f"        case '{x}': {' '.join(change() for _ in range(r.choice([1, 1, 1, 2])))}{'' if r.random() < .12 else ' break;'}" for x in letters]
    r.shuffle(cases)
    cases[-1] = cases[-1].removesuffix(" break;") + " break;"  # (else it runs on into `return 2`)
    prints = []
    for i in range(r.randint(4, 10)):
        c = test() if r.random() < .65 else f"{test()} {r.choice(['&&', '||'])} {test()}"
        prints.append(f"    if ({c}) " + (f'puts("w{i}");' if r.random() < .8 else f"say({i}, {name()});") + (f' else puts("e{i}");' if r.random() < .3 else ""))
    apart = all(k != "local" for *_, k in vs) and r.random() < .6  # the prints in a function of their own
    nl = "\n"
    return f"""#include <stdio.h>
#include <unistd.h>
{nl.join(f'{k}{t} {n} = {v};' for n, t, v, k in vs if k != 'local')}
__attribute__((noinline)) static void say(int i, int v) {{ printf(v ? "s%d yes\\n" : "s%d no\\n", i); }}
{f'__attribute__((noinline)) static void show(void) {{{nl}{nl.join(prints)}{nl}}}' if apart else ''}
int main(int argc, char **argv) {{
{nl.join(f'    {t} {n} = {v};' for n, t, v, k in vs if k == 'local')}
    int c;
    while ((c = getopt(argc, argv, "{letters}")) != -1)
        switch (c) {{
{nl.join(cases)}
        default: return 2;
        }}
{'    show();' if apart else nl.join(prints)}
    return 0;
}}
""", letters


def held(o: outside.Option, base: set[str], given: set[str]) -> tuple[list[str], list[str]]:
    """The lines about an option that what was printed without and with it contradicts, and those that left a condition out."""
    wrong, short = [], []
    for row in o.decides:
        how, words = row.how.split(" {")[0], set(re.findall(r'"(\w+)"', row.text))
        if "call puts(" not in row.text or not words:
            continue
        line = f"{row.how.format(o.names[0])}: {row.text}{row.when}"
        plain = " and " not in row.when and (not row.when or row.when.endswith("== -1"))
        if how == "changed by":
            m = re.search(r'is given "(\w+)" as argument 1, not "(\w+)"$', row.text)
            if m and (m[1] not in given or m[2] not in base):
                (wrong if plain else short).append(line)
        elif how in ("with", "not with"):
            without, runs = (base, given) if how == "with" else (given, base)
            if words <= without:
                wrong.append(line)
            elif plain and not words & runs:
                short.append(line)
    return wrong, short


def check(job: tuple[int, str, str, str]) -> dict:
    seed, cc, level, keep = job
    src, letters = program(random.Random(seed))
    with tempfile.TemporaryDirectory() as d:
        exe = os.path.join(d, f"{seed}.{cc}.{level}")
        with open(exe + ".c", "w") as f:
            f.write(src)
        subprocess.run([cc, "-" + level, "-w", "-o", exe, exe + ".c"], check=True)
        subprocess.run(["strip", exe], check=True)
        printed = lambda *a: set(subprocess.run([exe, *a], capture_output=True, text=True, timeout=10).stdout.split("\n")) - {""}
        b = open_binary(exe)
        found, base = outside.compute(b, *contracts.compute(b)).options, printed()
        out = {"job": f"{seed} {cc} -{level}", "wrong": [], "short": [], "told": 0, "of": 0}
        for x in letters:
            o, given = next((k for k in found if "-" + x in k.names), outside.Option(["-" + x])), printed("-" + x)
            for k, lines in zip(("wrong", "short"), held(o, base, given)):
                out[k] += lines
            for w in base ^ given:
                if w[0] in "we":
                    out["of"] += 1
                    out["told"] += any(f'"{w}"' in row.text for row in o.decides)
        if keep and (out["wrong"] or out["short"]):
            os.makedirs(keep, exist_ok=True)
            for end in ("", ".c"):
                with open(exe + end, "rb") as f, open(os.path.join(keep, os.path.basename(exe) + end), "wb") as g:
                    g.write(f.read())
    return out


def jobs(first: int, last: int, ccs: list[str], keep: str = "") -> list[tuple[int, str, str, str]]:
    """Two builds of each program."""
    both = list(itertools.product(ccs, LEVELS))
    return [(s, *b, keep) for s in range(first, last) for b in random.Random(s).sample(both, 2)]


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("first", type=int, nargs="?", default=0)
    ap.add_argument("last", type=int, nargs="?", default=500)
    ap.add_argument("--cc", default="gcc,clang")
    ap.add_argument("--keep", default="", help="put the programs with a line that does not hold here")
    a = ap.parse_args(argv)
    n = wrong = short = told = of = 0
    with ProcessPoolExecutor() as ex:
        for r in ex.map(check, jobs(a.first, a.last, a.cc.split(","), a.keep), chunksize=4):
            n, wrong, short, told, of = n + 1, wrong + bool(r["wrong"]), short + bool(r["short"]), told + r["told"], of + r["of"]
            for k in ("wrong", "short"):
                for line in r[k]:
                    print(f"{r['job']}: {'WRONG' if k == 'wrong' else 'a condition is left out'}: {line}")
    print(f"{n} programs: {wrong} with a wrong line, {short} with a condition left out; {told} of {of} effects told ({told / max(of, 1):.1%})")
    return bool(wrong)


if __name__ == "__main__":
    sys.exit(main())
