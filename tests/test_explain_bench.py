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


def run_of(tmp_path, name, explained=True, done=True):
    """A finished run of a small program, explained by a stub, in RUNS/<name>."""
    from test_explain import Writer
    from test_spec import compiled

    from maid import explain, spec
    from maid.binary import open_binary
    from maid.db import connect
    d = tmp_path / "runs" / name
    d.mkdir(parents=True)
    b, con = open_binary(compiled(d, "behaviour", "-O2", "-s")), connect(str(d / "maid.db"))
    _, made = spec.describe(con, b)
    if explained:
        explain.run(con, b, made, Writer())
    if done:
        (d / "done.txt").write_text("0")
    return b, con, made


def test_the_blind_sheet_is_written_once_and_only_when_every_tool_is_done(tmp_path, capsys):
    import json

    import extract
    import pytest
    run_of(tmp_path, "one")
    run_of(tmp_path, "two", done=False)  # stopped on the way: what it had explained is in its database
    runs, out = str(tmp_path / "runs"), tmp_path / "out"
    with pytest.raises(SystemExit, match="not finished: two"):
        extract.main([runs, str(out), "one", "two"])
    assert not (out / "sheet.json").exists()
    extract.main([runs, str(out), "one", "--failed", "two"])
    sheet, key = json.loads((out / "sheet.json").read_text()), json.loads((out / extract.KEY).read_text())
    # the failed tool's options count, as not explained
    assert len(key["options"]["two"]) == extract.OPTIONS and not any(o["shown"] for o in key["options"]["two"])
    assert sheet and all(set(r) == {"id", "program", "about", "claim"} for r in sheet)
    drawn = {o["option"] for o in key["options"]["one"]}
    assert {r["about"].removeprefix("option ") for r in sheet if r["about"].startswith("option ")} <= drawn
    with pytest.raises(SystemExit, match="has a sheet already"):
        extract.main([runs, str(out), "one", "--failed", "two"])
    assert json.loads((out / "sheet.json").read_text()) == sheet
    # verdicts on another sheet are refused
    (tmp_path / "v.jsonl").write_text("\n".join(json.dumps({"id": "abcdef-" + r["id"].split("-")[1], "true": True}) for r in sheet))
    with pytest.raises(SystemExit, match="another sheet"):
        score.main(str(out), str(tmp_path / "v.jsonl"))
    (tmp_path / "v.jsonl").write_text("\n".join(json.dumps({"id": r["id"], "true": True if k else None, "effect": True}) for k, r in enumerate(sheet)))
    score.main(str(out), str(tmp_path / "v.jsonl"))
    assert "true if those are" in capsys.readouterr().out


def test_the_job_keeps_to_its_own_folder_and_resumes(tmp_path):
    """The shell script with a stub for maid, in a folder with a space in its name beside one that must not be touched."""
    import hashlib
    import subprocess
    e, other = tmp_path / "my evals", tmp_path / "my"
    (other / "keep").mkdir(parents=True)
    f = e / "more-facts"
    (f / "bins").mkdir(parents=True)
    for p in ("one", "two"):
        (f / "bins" / f"{p}.strip").write_bytes(b"x")
        (f / "runs" / "main" / p).mkdir(parents=True)
        (f / "runs" / "main" / p / "maid.db").write_text(p)
    (f / "bins" / "SHA256SUMS").write_text("".join(f"{hashlib.sha256(b'x').hexdigest()}  {p}.strip\n" for p in ("one", "two")))
    stub = tmp_path / "python stub"  # `explain` fails for "two" the first time
    stub.write_text('#!/bin/bash\necho "$*" >> "$LOG"\ncase "$*" in *"maid explain"*two.strip*) [ -e "$LOG.again" ] || exit 3;; esac\nexit 0\n')
    stub.chmod(0o755)
    job = os.path.join(HERE, "..", "bench", "explain", "job-explain.sh")
    env = {**os.environ, "E": str(e), "PY": str(stub), "MAID_SRC": "src", "PROGS": "one two", "LOG": str(tmp_path / "log"), "HOME": str(tmp_path)}

    def go():
        subprocess.run(["bash", "-c", f'serve() {{ :; }}; export -f serve; bash "{job}"'], env=env, check=True, cwd=tmp_path)
        return [(e / "explain" / "runs" / p / "done.txt").exists() for p in ("one", "two")]

    before = sorted((str(p), p.read_bytes()) for p in f.rglob("*") if p.is_file())
    assert go() == [True, False] and (other / "keep").exists()
    (tmp_path / "log.again").touch()
    assert go() == [True, True]
    said = (tmp_path / "log").read_text()
    assert said.count("one.strip") == 1 and said.count("two.strip") == 2
    assert sorted((str(p), p.read_bytes()) for p in f.rglob("*") if p.is_file()) == before
