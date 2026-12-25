"""Draws the README's accuracy chart and tables from the graded claims in docs/paper/data/.

    python scripts/accuracy_chart.py            # after adding a result: redraw the chart and the README block
    python scripts/accuracy_chart.py --check    # fails if they are out of date (tests/test_docs.py runs this)

To add a result, append one row to docs/paper/data/accuracy-history.csv and run this file. Only blind-graded
claims about real programs that no earlier measurement or change had used belong there (docs/ACCURACY.md, "The
target"). The small test programs and hosted models have their own tables. Columns:

    graded       the day the claims were graded
    version      the day the measured settings became maid's defaults
    commit       the commit of main that made them so; rows with the same commit are pooled into one point
    model        the model that wrote the claims
    test, arm    which test, and which of its arms this row is
    default      yes: a point on the chart. no: a variant that was tried and not adopted, kept for the record
    tools, claims, true, as_graded   counts; `true` counts borderline claims as false, `as_graded` keeps the
                 grader's own call. They are checked against the claims themselves
    graders      how many graded, and who
    run          the commit and the switches of the measured run
    data         the graded claims, in docs/paper/data/: rows with arm, program, true, borderline and mark, or a
                 sheet of `maid accuracy sheet --blind` with its .key.json beside it

Needs nothing but Python and this checkout.
"""

from __future__ import annotations

import csv
import datetime
import json
import math
import pathlib
import random
import sys
from html import escape
from typing import Any

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))
from maid.blind import join  # noqa: E402

DATA = ROOT / "docs" / "paper" / "data"
HISTORY = DATA / "accuracy-history.csv"
CHARTS = {"light": ROOT / "docs" / "fig" / "accuracy-light.svg", "dark": ROOT / "docs" / "fig" / "accuracy-dark.svg"}
README = ROOT / "README.md"
START, END = "<!-- accuracy:start, written by scripts/accuracy_chart.py -->", "<!-- accuracy:end -->"
GOAL = 90
MARKS = (("sure", "**sure**"), ("unmarked", "no mark"), ("unsure", "**unsure**"))


def holds(r: dict) -> bool:
    return bool(r["true"]) and not r.get("borderline")


def claims(name: str, arm: str) -> list[dict]:
    """The graded claims of one arm."""
    path = DATA / name
    rows = [json.loads(line) for line in path.read_text().splitlines() if line.strip()]
    if rows and "arm" not in rows[0]:
        try:  # every sheet numbers its claims from g0, so join() also compares program, function and claim
            rows = join(rows, json.loads(path.with_name(path.name.removesuffix(".jsonl") + ".key.json").read_text()))
        except (KeyError, ValueError) as e:
            raise SystemExit(f"{name}: {e}") from None
    return [r for r in rows if r["arm"] == arm and r["true"] is not None]


def interval(rows: list[dict]) -> tuple[float, float]:
    """A 95% interval in percent: the wider, at each end, of the Wilson interval, which takes claims as
    independent, and one that resamples whole programs, which does not but is too narrow for few programs."""
    k, n, z = sum(map(holds, rows)), len(rows), 1.959964
    mid, half = k + z * z / 2, z * math.sqrt(k * (n - k) / n + z * z / 4)
    lo, hi = (mid - half) / (n + z * z), (mid + half) / (n + z * z)
    by: dict[str, list[int]] = {}
    for r in rows:
        t = by.setdefault(r["program"], [0, 0])
        t[0] += holds(r)
        t[1] += 1
    groups, rng, xs = [by[p] for p in sorted(by)], random.Random(1), []
    for _ in range(10_000 if len(groups) > 1 else 0):
        pick = [groups[int(rng.random() * len(groups))] for _ in groups]
        xs.append(sum(t for t, _ in pick) / sum(c for _, c in pick))
    xs.sort()
    if xs:
        lo, hi = min(lo, xs[250]), max(hi, xs[9749])
    return 100 * lo, 100 * hi


def history() -> list[dict]:
    """The rows of the data file, each with its claims; an error names any count the claims do not bear out."""
    with open(HISTORY, newline="") as f:
        rows = list(csv.DictReader(f))
    for i, r in enumerate(rows, 2):
        got = r["rows"] = claims(r["data"], r["arm"])
        real = {"tools": len({c["program"] for c in got}), "claims": len(got), "true": sum(map(holds, got)),
                "as_graded": sum(bool(c["true"]) for c in got)}
        if any(str(v) != r[k] for k, v in real.items()):
            raise SystemExit(f"{HISTORY.name} line {i}: {r['data']}, arm {r['arm']}, holds {real}")
        if r["default"] not in ("yes", "no"):
            raise SystemExit(f"{HISTORY.name} line {i}: default is yes or no")
    return rows


def versions(rows: list[dict]) -> list[dict]:
    """One entry for each version of maid's defaults, oldest first, with all its tests pooled."""
    out: dict[str, dict] = {}
    for r in rows:
        if r["default"] != "yes":
            continue
        v = out.setdefault(r["commit"], {"commit": r["commit"], "date": r["version"], "model": r["model"], "tests": []})
        if (v["date"], v["model"]) != (r["version"], r["model"]):
            raise SystemExit(f"{HISTORY.name}: the rows of {r['commit']} differ in date or model")
        v["tests"].append({"name": r["test"], "rows": r["rows"], "rate": rate(r["rows"]), "tools": int(r["tools"])})
    for v in out.values():
        v["rows"] = [c for t in v["tests"] for c in t["rows"]]
        v["tools"] = len({c["program"] for c in v["rows"]})
        v["rate"], v["interval"] = rate(v["rows"]), interval(v["rows"])
    return sorted(out.values(), key=lambda v: v["date"])


def rate(rows: list[dict]) -> float:
    return 100 * sum(map(holds, rows)) / len(rows)


def day(iso: str) -> str:
    d = datetime.date.fromisoformat(iso)
    return f"{d.day} {d:%b %Y}"


def span(iv: tuple[float, float]) -> str:
    return f"{iv[0]:.0f} to {iv[1]:.0f}%"


THEMES = {"light": {"bg": "#ffffff", "ink": "#191919", "ink2": "#666666", "grid": "#e7e7e7", "axis": "#c2c2c2", "mark": "#257de0"},
          "dark": {"bg": "#0d1117", "ink": "#efefef", "ink2": "#9c9c9c", "grid": "#2a2f37", "axis": "#474c55", "mark": "#338ced"}}


def chart(vs: list[dict], theme: str) -> str:
    c = THEMES[theme]
    left, right, top, plot, bottom = 52, 20, 112, 250, 84
    width, height = max(760, left + right + 130 * len(vs)), top + plot + bottom
    low = min([40.0] + [10 * math.floor(min(v["interval"][0], *(t["rate"] for t in v["tests"])) / 10) for v in vs])
    step = (width - left - right) / len(vs)

    def y(p: float) -> float:
        return round(top + plot * (100 - p) / (100 - low), 1)

    def text(x: float, at: float, s: str, size: float = 12, ink: str = "ink2", anchor: str = "middle", more: str = "") -> str:
        return (f'<text x="{x:.1f}" y="{at:.1f}" font-size="{size}" fill="{c[ink]}" text-anchor="{anchor}"'
                f'{" " + more if more else ""}>{escape(s)}</text>')
    halo = f'stroke="{c["bg"]}" stroke-width="4" stroke-linejoin="round" paint-order="stroke"'
    out = [f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {width} {height}" width="{width}" height="{height}" role="img" '
           f'aria-labelledby="t d" font-family="system-ui, -apple-system, \'Segoe UI\', sans-serif">',
           "<title id=\"t\">Share of maid's claims that are true on real programs, by version</title>",
           f'<desc id="d">{escape(describe(vs))}</desc>',
           f'<rect width="{width}" height="{height}" fill="{c["bg"]}"/>',
           text(16, 30, "How many of maid's claims are true, on real programs it had never seen", 17, "ink", "start", 'font-weight="600"'),
           text(16, 51, "Every claim the model wrote, whatever its mark. Graded blind; a close call counts as false.", 12.5, "ink2", "start"),
           f'<circle cx="21" cy="73" r="5.5" fill="{c["mark"]}"/>',
           text(32, 77, "a version of maid, all its tests together, with the 95% interval", 12, "ink2", "start"),
           f'<circle cx="391" cy="73" r="3.8" fill="{c["bg"]}" stroke="{c["mark"]}" stroke-width="1.6"/>',
           text(401, 77, "one test of that version", 12, "ink2", "start")]
    for p in range(int(low), 101, 10):
        if (100 - p) % 20 == 0:
            line = c["axis"] if p == low else c["grid"]
            out += [f'<line x1="{left}" x2="{width - right}" y1="{y(p)}" y2="{y(p)}" stroke="{line}"/>',
                    text(left - 8, y(p) + 4, f"{p}%", 12, "ink2", "end")]
    out += [f'<line x1="{left}" x2="{width - right}" y1="{y(GOAL)}" y2="{y(GOAL)}" stroke="{c["ink2"]}" stroke-width="1.5" '
            'stroke-dasharray="6 4"/>', text(left + 4, y(GOAL) - 7, f"goal {GOAL}%", 12, "ink2", "start")]
    xs = [left + step * (i + 0.5) for i in range(len(vs))]
    if len(vs) > 1:
        path = " ".join(f"{x:.1f},{y(v['rate'])}" for x, v in zip(xs, vs))
        out.append(f'<polyline points="{path}" fill="none" stroke="{c["mark"]}" stroke-width="2" stroke-linejoin="round"/>')
    for x, v in zip(xs, vs):
        lo, hi = v["interval"]
        out.append(f'<line x1="{x:.1f}" x2="{x:.1f}" y1="{y(hi)}" y2="{y(lo)}" stroke="{c["mark"]}" stroke-width="2" stroke-linecap="round"/>')
        for i, t in enumerate(v["tests"] if len(v["tests"]) > 1 else []):  # side by side: two tests can have one rate
            out.append(f'<circle cx="{x - 20 - 12 * i:.1f}" cy="{y(t["rate"])}" r="3.8" fill="{c["bg"]}" stroke="{c["mark"]}" stroke-width="1.6"/>')
        out += [f'<circle cx="{x:.1f}" cy="{y(v["rate"])}" r="6.5" fill="{c["mark"]}" stroke="{c["bg"]}" stroke-width="2"/>',
                text(x, y(hi) - 9, f"{v['rate']:.0f}%", 17, "ink", more=f'font-weight="600" {halo}'),
                text(x + 11, y(lo) + 1, span(v["interval"]), 11, "ink2", "start", halo),
                text(x, top + plot + 21, day(v["date"]), 12.5, "ink", more='font-weight="600"'),
                text(x, top + plot + 38, f"commit {v['commit']}"), text(x, top + plot + 54, v["model"]),
                text(x, top + plot + 70, f"{v['tools']} tools, {len(v['rows'])} claims")]
    return "\n".join(out + ["</svg>"]) + "\n"


def describe(vs: list[dict]) -> str:
    each = "; ".join(f"{day(v['date'])} (commit {v['commit']}, {v['model']}): {v['rate']:.0f}%, 95% interval {span(v['interval'])}, "
                     f"{len(v['rows'])} claims on {v['tools']} tools" for v in vs)
    return f"{each}. The goal is {GOAL}%."


def block(vs: list[dict]) -> str:
    """The generated part of the README: the chart, its numbers, and what the newest version's marks are worth."""
    light, dark = (CHARTS[t].relative_to(ROOT).as_posix() for t in ("light", "dark"))
    out = [START, "<picture>", f'  <source media="(prefers-color-scheme: dark)" srcset="{dark}">',
           f'  <img src="{light}" width="760" alt="Chart of the share of maid\'s claims that are true. {escape(describe(vs))}">', "</picture>", "",
           "| maid's defaults as of | model | tools | claims true, close calls as false | 95% interval | close calls as graded |",
           "|---|---|---|---|---|---|"]
    for v in vs:
        n, k, g = len(v["rows"]), sum(map(holds, v["rows"])), sum(bool(r["true"]) for r in v["rows"])
        out.append(f"| {day(v['date'])}, `{v['commit']}` | {v['model']} | {v['tools']} | {k} of {n} (**{100 * k / n:.0f}%**) | "
                   f"{span(v['interval'])} | {g} of {n} ({100 * g / n:.0f}%) |")
    new = vs[-1]["rows"]
    if all(r.get("mark") for r in new):
        out += ["", f"What the marks in a report are worth, on the same claims of the newest version (`{vs[-1]['commit']}`):", "",
                "| the report says | claims true | 95% interval |", "|---|---|---|"]
        for mark, name in MARKS:
            some = [r for r in new if r["mark"] == mark]
            if some:
                out.append(f"| {name} | {sum(map(holds, some))} of {len(some)} ({rate(some):.0f}%) | {span(interval(some))} |")
    return "\n".join(out + [END])


def wanted() -> dict[pathlib.Path, str]:
    vs = versions(history())
    old = README.read_text()
    a, b = old.find(START), old.find(END)
    if a < 0 or b < a:
        raise SystemExit(f"README.md has no '{START}' ... '{END}' block")
    return {CHARTS[t]: chart(vs, t) for t in CHARTS} | {README: old[:a] + block(vs) + old[b + len(END):]}


def main(argv: list[str]) -> Any:
    files = wanted()
    stale = [p for p, s in files.items() if not p.exists() or p.read_text() != s]
    names = ", ".join(p.relative_to(ROOT).as_posix() for p in stale)
    if argv == ["--check"]:
        return f"out of date: {names}. Run python scripts/accuracy_chart.py" if stale else 0
    if argv:
        return __doc__
    for p in stale:
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(files[p])
    print("wrote " + names if stale else "nothing to change")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
