"""The scorer of the explain test (bench/explain) follows its plan."""

import os
import sys

from conftest import HERE

sys.path.insert(0, os.path.join(HERE, "..", "bench", "explain"))
import score  # noqa: E402


def key(options: int, told: int, per: int = 4):
    """Ten tools with the same rows each."""
    rows, opts = {}, {}
    for t in range(10):
        p = f"t{t}"
        opts[p] = [{"option": f"-{k}", "shown": 1} for k in range(options)]
        for k in range(told):
            rows[f"{p}o{k}"] = {"program": p, "src": "option", "option": f"-{k}", "part": "", "claim": "x"}
        for src in ("program", "held", "rollup"):
            for k in range(per):
                rows[f"{p}{src}{k}"] = {"program": p, "src": src, "part": "How it works", "claim": "x"}
    return {"rows": rows, "options": opts}


def test_the_bars_are_the_plans():
    k = key(options=6, told=5)
    good = {i: {"id": i, "true": True, "effect": True} for i in k["rows"]}
    assert score.result(k, good)["verdict"] == {"option": "PASS", "program": "PASS"}
    # a true sentence that does not say what the option does explains nothing
    x = score.result(k, {i: dict(v, effect=i.endswith(("o0", "o1"))) for i, v in good.items()})
    assert x["explained"] == 2 / 6 and x["verdict"]["option"] == "BETWEEN"
    # what cannot be settled is false, and truer rollup claims keep the report off
    x = score.result(k, {i: dict(v, true=None if i in ("t0program0", "t1program1") else True) for i, v in good.items()})
    assert x["verdict"] == {"option": "PASS", "program": "BETWEEN"}
    x = score.result(k, {i: dict(v, true="program" not in i or i.endswith("0")) for i, v in good.items()})
    assert x["verdict"]["program"] == "FAIL" and x["interval"][0] < 0.85
