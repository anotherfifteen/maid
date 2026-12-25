"""Draws the README's coverage chart and tables from the rebuild scores in docs/paper/data/rebuild/.

    python scripts/coverage_chart.py            # after adding a result: redraw the chart and the README block
    python scripts/coverage_chart.py --check    # fails if they are out of date (tests/test_docs.py runs this)

Coverage is measured by rebuilding (bench/rebuild): a model that has never seen a program writes it again from
maid's report, and the rebuild is run on the same inputs as the original. The score is the share of those runs
with the same output and exit status. To add a result, copy the scores.json that `rebuild.py compare` wrote into
docs/paper/data/rebuild/ROUND/, add one row to docs/paper/data/coverage-history.csv and run this file. Columns:

    measured     the day the rebuilds were scored
    version      the day the measured reports' maid became main
    commit       the commit of main that wrote the reports
    new, label   what that version's reports had that the one before did not, for the table and, in a few words, the chart
    round        the folder of the scores; what one round measured shares the rebuilding model and its settings
    given        what the rebuilding model was given
    rebuilder    the model that rebuilt the programs
    role         version: a point on the chart, on the twelve programs; rows with the same commit are pooled
                 pending: a version not measured yet, an empty place on the chart (no counts); goes when it is measured
                 outside: measured another way, drawn apart and never joined to the points
                 given: another arm of a round, for the second table; "only its name" and "its source code" are the
                 chart's floor and ceiling
                 record: kept for the record, not shown
    programs, cases, passed   counts, checked against the scores
    run          the job, the settings
    data         the scores, in docs/paper/data/rebuild/

The points of the chart must share one rebuilding model: a stronger one lifts every score and would look like
progress. Needs nothing but Python and this checkout.
"""

from __future__ import annotations

import csv
import json
import pathlib
import random
import sys
from html import escape
from typing import Any

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
from accuracy_chart import DATA, README, ROOT, THEMES, day, span

HISTORY = DATA / "coverage-history.csv"
SCORES = DATA / "rebuild"
CHARTS = {t: ROOT / "docs" / "fig" / f"coverage-{t}.svg" for t in THEMES}
START, END = "<!-- coverage:start, written by scripts/coverage_chart.py -->", "<!-- coverage:end -->"
# bench/rebuild/progs, in the harness's order; its real tools are too big to rebuild in one answer and are left out
OWN = ("dates", "huffman", "lru", "csvstat", "stackvm", "utf8", "bigfact", "glob", "ledger", "maze", "roman", "bracket")
FLOOR, CEILING = "only its name", "its source code"
ROLES = ("version", "pending", "outside", "given", "record")


def scores(name: str) -> dict[str, tuple[int, int]]:
    """Runs matched and runs tried, for each of the twelve programs in one scores.json."""
    got = json.loads((SCORES / name).read_text())["programs"]
    lost = [p for p in OWN if "harness_error" in got.get(p, {})]
    if lost:
        raise SystemExit(f"{name}: not scored: {', '.join(lost)}")
    return {p: (got[p]["pass"], got[p]["cases"]) for p in OWN if p in got}


def history() -> list[dict]:
    """The rows of the data file, each with its scores; an error names any count the scores do not bear out."""
    with open(HISTORY, newline="") as f:
        rows = list(csv.DictReader(f))
    for i, r in enumerate(rows, 2):
        where = f"{HISTORY.name} line {i}"
        if r["role"] not in ROLES:
            raise SystemExit(f"{where}: role is one of {', '.join(ROLES)}")
        if r["role"] == "pending":
            if r["data"] or r["passed"]:
                raise SystemExit(f"{where}: a pending version has no scores; a measured one has role version")
            continue
        got = r["scores"] = scores(r["data"])
        real = {"programs": len(got), "cases": sum(n for _, n in got.values()), "passed": sum(k for k, _ in got.values())}
        if any(str(v) != r[k] for k, v in real.items()):
            raise SystemExit(f"{where}: {r['data']} holds {real}")
        if r["role"] != "outside" and len(got) != len(OWN):
            raise SystemExit(f"{where}: {r['data']} has {len(got)} of the {len(OWN)} programs; only an outside check may have fewer")
    return rows


def pool(rows: list[dict]) -> dict:
    """The rate of some rows together, in percent, and its 95% interval with programs resampled."""
    k, n = sum(int(r["passed"]) for r in rows), sum(int(r["cases"]) for r in rows)
    each = [sum(r["scores"][p][0] for r in rows) / sum(r["scores"][p][1] for r in rows) for p in rows[0]["scores"]]
    rng = random.Random(1)
    xs = sorted(sum(each[int(rng.random() * len(each))] for _ in each) / len(each) for _ in range(10_000))
    return {"rows": rows, "passed": k, "cases": n, "rate": 100 * k / n, "interval": (100 * xs[250], 100 * xs[9749])}


def collect(rows: list[dict]) -> dict:
    """What the chart shows: the versions, oldest first, the floor, the ceiling, and the outside checks."""
    vs: dict[str, dict] = {}
    for r in rows:
        if r["role"] in ("version", "pending"):
            v = vs.setdefault(r["commit"], {"commit": r["commit"], "date": r["version"], "new": r["new"], "label": r["label"], "got": []})
            if (v["date"], v["new"], v["label"]) != (r["version"], r["new"], r["label"]):
                raise SystemExit(f"{HISTORY.name}: the rows of {r['commit']} differ in date, new or label")
            v["got"].append(r)
    for v in vs.values():
        if len({r["role"] for r in v["got"]}) > 1:
            raise SystemExit(f"{HISTORY.name}: {v['commit']} is measured, so its pending row has to go")
        v |= pool(v["got"]) if v["got"][0]["role"] == "version" else {"rate": None}
    models = {r["rebuilder"] for r in rows if r["role"] == "version"}
    if len(models) != 1:
        raise SystemExit(f"{HISTORY.name}: the versions were rebuilt by {sorted(models)}; the chart needs one model for all")
    model = models.pop()
    ends = {g: pool([r for r in rows if r["given"] == g and r["role"] == "given" and r["rebuilder"] == model]) for g in (FLOOR, CEILING)}
    last = max(r["round"] for r in rows if r["given"] == CEILING and r["role"] == "given")  # the newest round with every arm
    return {"versions": sorted(vs.values(), key=lambda v: v["date"]), "model": model, "floor": ends[FLOOR], "ceiling": ends[CEILING],
            "outside": [r | {"rate": 100 * int(r["passed"]) / int(r["cases"])} for r in rows if r["role"] == "outside"],
            "arms": sorted((pool([r]) for r in rows if r["round"] == last and r["role"] in ("version", "given")), key=lambda a: a["rate"])}


def chart(c: dict, theme: str) -> str:
    t, vs, outside = THEMES[theme], c["versions"], c["outside"]
    left, right, top, plot, bottom, gap = 52, 20, 118, 250, 84, 26
    slots = len(vs) + 1.25 * len(outside)
    width, height = max(760, int(left + right + gap + 165 * slots)), top + plot + bottom
    step = (width - left - right - (gap if outside else 0)) / slots
    edge = left + step * len(vs)  # where the comparable part ends

    def y(p: float) -> float:
        return round(top + plot * (100 - p) / 100, 1)

    def text(x: float, at: float, s: str, size: float = 12, ink: str = "ink2", anchor: str = "middle", more: str = "") -> str:
        return (f'<text x="{x:.1f}" y="{at:.1f}" font-size="{size}" fill="{t[ink]}" text-anchor="{anchor}"'
                f'{" " + more if more else ""}>{escape(s)}</text>')

    def level(p: float) -> str:
        return f'<line x1="{left}" x2="{edge:.1f}" y1="{y(p)}" y2="{y(p)}" stroke="{t["ink2"]}" stroke-width="1.5" stroke-dasharray="6 4"/>'
    halo = f'stroke="{t["bg"]}" stroke-width="4" stroke-linejoin="round" paint-order="stroke"'
    bold = 'font-weight="600"'
    out = [(f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {width} {height}" width="{width}" height="{height}" role="img" '
            f'aria-labelledby="t d" font-family="system-ui, -apple-system, \'Segoe UI\', sans-serif">'),
           '<title id="t">How much of a program can be rebuilt from maid\'s report, by version</title>',
           f'<desc id="d">{escape(describe(c))}</desc>',
           f'<rect width="{width}" height="{height}" fill="{t["bg"]}"/>',
           text(16, 30, "How much of a program can be rebuilt from maid's report alone", 17, "ink", "start", bold),
           text(16, 51, f"A model rewrites each of {len(OWN)} programs from its report. Score: test runs where the rewrite does what the original did.",
                12.5, "ink2", "start"),
           f'<circle cx="21" cy="73" r="5.5" fill="{t["mark"]}"/>',
           text(32, 77, "a version of maid, with the 95% interval", 12, "ink2", "start"),
           f'<circle cx="276" cy="73" r="3.8" fill="{t["bg"]}" stroke="{t["mark"]}" stroke-width="1.6"/>',
           text(286, 77, "one round of rebuilding", 12, "ink2", "start")]
    if outside:
        out += [diamond(442, 73, 5.5, t), text(454, 77, "an outside check, done another way", 12, "ink2", "start")]
    for p in range(0, 101, 20):
        for a, b in [(left, edge)] + ([(edge + gap, width - right)] if outside else []):
            out.append(f'<line x1="{a:.1f}" x2="{b:.1f}" y1="{y(p)}" y2="{y(p)}" stroke="{t["axis"] if p == 0 else t["grid"]}"/>')
        out.append(text(left - 8, y(p) + 4, f"{p}%", 12, "ink2", "end"))
    top_, low = c["ceiling"]["rate"], c["floor"]["rate"]
    out += [level(top_), text(left + 4, y(top_) + 15, f"given the source code instead: {top_:.0f}%", 12, "ink2", "start", halo),
            level(low), text(edge - 4, y(low) - 7, f"given only the program's name: {low:.0f}%", 12, "ink2", "end", halo)]
    xs = [left + step * (i + 0.5) for i in range(len(vs))]
    done = [(x, v) for x, v in zip(xs, vs) if v["rate"] is not None]
    if len(done) > 1:
        path = " ".join(f"{x:.1f},{y(v['rate'])}" for x, v in done)
        out.append(f'<polyline points="{path}" fill="none" stroke="{t["mark"]}" stroke-width="2" stroke-linejoin="round"/>')
    for x, v in zip(xs, vs):
        out += [text(x, top + plot + 21, day(v["date"]), 12.5, "ink", more=bold), text(x, top + plot + 38, f"commit {v['commit']}"),
                text(x, top + plot + 54, v["label"])]
        if v["rate"] is None:
            out += [(f'<rect x="{x - 58:.1f}" y="{y(62)}" width="116" height="{y(38) - y(62):.1f}" rx="6" fill="{t["bg"]}" stroke="{t["axis"]}" '
                     'stroke-width="1.5" stroke-dasharray="4 4"/>'), text(x, y(50) - 3, "not measured"), text(x, y(50) + 13, "yet")]
            continue
        lo, hi = v["interval"]
        out.append(f'<line x1="{x:.1f}" x2="{x:.1f}" y1="{y(hi)}" y2="{y(lo)}" stroke="{t["mark"]}" stroke-width="2" stroke-linecap="round"/>')
        for i, r in enumerate(v["rows"] if len(v["rows"]) > 1 else []):
            out.append(f'<circle cx="{x - 20 - 12 * i:.1f}" cy="{y(100 * int(r["passed"]) / int(r["cases"]))}" r="3.8" fill="{t["bg"]}" '
                       f'stroke="{t["mark"]}" stroke-width="1.6"/>')
        n = len(v["rows"])
        out += [f'<circle cx="{x:.1f}" cy="{y(v["rate"])}" r="6.5" fill="{t["mark"]}" stroke="{t["bg"]}" stroke-width="2"/>',
                text(x, y(hi) - 9, f"{v['rate']:.0f}%", 17, "ink", more=f'{bold} {halo}'),
                text(x + 11, y(hi) + 14, span(v["interval"]), 11, "ink2", "start", halo),
                text(x, top + plot + 70, f"{v['cases']} runs, rebuilt {'once' if n == 1 else 'twice' if n == 2 else f'{n} times'}")]
    for i, r in enumerate(outside):
        x = edge + gap + 1.25 * step * (i + 0.5)
        out += [diamond(x, y(r["rate"]), 7, t), text(x + 14, y(r["rate"]) + 6, f"{r['rate']:.0f}%", 17, "ink", "start", f'{bold} {halo}'),
                *(text(x, y(76) + 16 * j, s) for j, s in enumerate(("Not comparable with the points:", f"only {r['programs']} of the programs, another", "rebuilding model, done once"))),
                text(x, top + plot + 21, day(r["measured"]), 12.5, "ink", more=bold), text(x, top + plot + 38, f"commit {r['commit']}"),
                text(x, top + plot + 54, r["label"]), text(x, top + plot + 70, f"{r['programs']} C programs, {r['cases']} runs")]
    return "\n".join(out + ["</svg>"]) + "\n"


def diamond(x: float, y: float, r: float, t: dict) -> str:
    return (f'<path d="M{x:.1f} {y - r:.1f}L{x + r:.1f} {y:.1f}L{x:.1f} {y + r:.1f}L{x - r:.1f} {y:.1f}Z" fill="{t["bg"]}" '
            f'stroke="{t["ink2"]}" stroke-width="1.8" stroke-linejoin="round"/>')


def describe(c: dict) -> str:
    each = "; ".join(f"{day(v['date'])} (commit {v['commit']}): " + ("not measured yet" if v["rate"] is None else
                     f"{v['rate']:.0f}%, 95% interval {span(v['interval'])}, {v['cases']} runs") for v in c["versions"])
    apart = "".join(f" Apart from these, an outside check on {r['programs']} C programs, rebuilt once by another model from computed "
                    f"facts only: {r['rate']:.0f}%." for r in c["outside"])
    return (f"{each}. Twelve programs, rebuilt by {c['model']}. Given only the program's name it reaches {c['floor']['rate']:.0f}%, "
            f"given the source code {c['ceiling']['rate']:.0f}%.{apart}")


def block(c: dict) -> str:
    """The generated part of the README: the chart, its numbers, and what the same model does with other material."""
    light, dark = (CHARTS[t].relative_to(ROOT).as_posix() for t in ("light", "dark"))
    out = [START, "<picture>", f'  <source media="(prefers-color-scheme: dark)" srcset="{dark}">',
           f'  <img src="{light}" width="760" alt="Chart of how much of a program can be rebuilt from maid\'s report. {escape(describe(c))}">',
           "</picture>", "", "| maid's reports as of | new in them | rebuilt by | programs | runs that match the original | 95% interval |",
           "|---|---|---|---|---|---|"]
    for v in c["versions"]:
        name = f"| {day(v['date'])}, `{v['commit']}` | {v['new']} | "
        out.append(name + (f"{c['model']} | {len(OWN)} | not measured yet | |" if v["rate"] is None else
                           f"{c['model']} | {len(OWN)} | {v['passed']} of {v['cases']} (**{v['rate']:.0f}%**) | {span(v['interval'])} |"))
    out += [f"| outside check, `{r['commit']}` | {r['new']} | {r['rebuilder']} | {r['programs']} in C | {r['passed']} of {r['cases']} "
            f"({r['rate']:.0f}%) | not comparable |" for r in c["outside"]]
    out += ["", f"What {c['model']} rebuilt from other material, in one round on the same twelve programs:", "",
            "| it was given | runs that match the original | 95% interval |", "|---|---|---|"]
    for a in c["arms"]:
        r = a["rows"][0]
        name = f"**{r['given']}** (`{r['commit']}`)" if r["role"] == "version" else r["given"]
        out.append(f"| {name} | {a['passed']} of {a['cases']} ({a['rate']:.0f}%) | {span(a['interval']) if a['passed'] < a['cases'] else ''} |")
    return "\n".join(out + [END])


def wanted() -> dict[pathlib.Path, str]:
    c = collect(history())
    old = README.read_text()
    a, b = old.find(START), old.find(END)
    if a < 0 or b < a:
        raise SystemExit(f"README.md has no '{START}' ... '{END}' block")
    return {CHARTS[t]: chart(c, t) for t in CHARTS} | {README: old[:a] + block(c) + old[b + len(END):]}


def main(argv: list[str]) -> Any:
    files = wanted()
    stale = [p for p, s in files.items() if not p.exists() or p.read_text() != s]
    names = ", ".join(p.relative_to(ROOT).as_posix() for p in stale)
    if argv == ["--check"]:
        return f"out of date: {names}. Run python scripts/coverage_chart.py" if stale else 0
    if argv:
        return __doc__
    for p in stale:
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(files[p])
    print("wrote " + names if stale else "nothing to change")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
