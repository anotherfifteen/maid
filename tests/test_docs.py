"""The docs keep up with the code: every command, tool, MCP tool and module is documented."""

import json
import pathlib
import re
import subprocess
import sys

import pytest

from maid.mcp_server import Server
from maid.tools import TOOL_SPECS

ROOT = pathlib.Path(__file__).resolve().parent.parent
DOCS = ROOT / "docs"


def test_every_command_is_in_the_usage_guide():
    usage = (DOCS / "USAGE.md").read_text()
    cli = (ROOT / "src" / "maid" / "cli.py").read_text()
    for cmd in re.findall(r'sub\.add_parser\("(\w+)"', cli):
        assert f"## maid {cmd}" in usage or f"maid {cmd}" in usage, cmd
    for opt in set(re.findall(r'add_argument\("(--[a-z-]+)"', cli)):
        assert opt in usage, f"{opt} is not in docs/USAGE.md"


def test_every_evidence_tool_is_documented():
    tools = (DOCS / "TOOLS.md").read_text()
    for name in TOOL_SPECS:
        assert f"`{name}`" in tools, name


def test_every_mcp_tool_and_argument_is_documented():
    mcp = (DOCS / "MCP.md").read_text()
    for name, (_, schema, _) in Server().tools.items():
        assert f"`{name}`" in mcp, name
        for arg in schema["properties"]:
            assert f"`{arg}`" in mcp or arg == "binary", f"{name}.{arg}"


def test_every_module_is_in_the_architecture_doc():
    arch = (DOCS / "ARCHITECTURE.md").read_text()
    for f in (ROOT / "src" / "maid").glob("*.py"):
        if f.name not in ("__init__.py", "__main__.py"):
            assert f.name in arch, f.name


def test_the_accuracy_chart_shows_the_graded_claims():
    """docs/paper/data/accuracy-history.csv, the claims it names, the charts and the README block agree."""
    run = subprocess.run([sys.executable, str(ROOT / "scripts" / "accuracy_chart.py"), "--check"], capture_output=True, text=True)
    assert run.returncode == 0, run.stderr


def test_the_accuracy_chart_refuses_a_sheet_with_another_sheets_key(tmp_path, monkeypatch):
    monkeypatch.syspath_prepend(str(ROOT / "scripts"))
    import accuracy_chart

    def key(claim):
        return json.dumps({"claims": {"g0": {"arm": "new", "program": "ed", "func": "main", "mark": "sure",
                                             "claim": {"claim": claim}}}})
    monkeypatch.setattr(accuracy_chart, "DATA", tmp_path)
    (tmp_path / "s.jsonl").write_text(json.dumps({"id": "g0", "program": "ed", "func": "main", "claim": "It returns 0.",
                                                  "true": True, "borderline": False, "why": ""}))
    (tmp_path / "s.key.json").write_text(key("It returns 0."))
    assert [r["mark"] for r in accuracy_chart.claims("s.jsonl", "new")] == ["sure"]
    (tmp_path / "s.key.json").write_text(key("It returns 1."))
    with pytest.raises(SystemExit, match="do not hold the same claims"):
        accuracy_chart.claims("s.jsonl", "new")


def test_the_coverage_chart_shows_the_rebuild_scores():
    """docs/paper/data/coverage-history.csv, the scores it names, the charts and the README block agree."""
    run = subprocess.run([sys.executable, str(ROOT / "scripts" / "coverage_chart.py"), "--check"], capture_output=True, text=True)
    assert run.returncode == 0, run.stderr


@pytest.mark.parametrize(("old", "new", "error"), [
    ("version,12,480,89,", "version,12,480,90,", "holds .*'passed': 89"),  # a count the scores do not bear out
    ("version,12,480,89,", "outside,12,480,89,", None),
    ("outside,8,320,311,", "version,8,320,311,", "only an outside check may have fewer"),
    ("maid's report,Claude Sonnet 5.5,version,12,480,89,", "maid's report,Another model,version,12,480,89,", "one model for all"),
    (",2026-12-25,b056276,", ",2026-12-21,722e0ba,", "differ in date, new or label"),
])
def test_the_coverage_chart_refuses_what_does_not_belong(tmp_path, monkeypatch, old, new, error):
    monkeypatch.syspath_prepend(str(ROOT / "scripts"))
    import coverage_chart
    text = coverage_chart.HISTORY.read_text()
    assert old in text
    monkeypatch.setattr(coverage_chart, "HISTORY", tmp_path / "coverage-history.csv")
    coverage_chart.HISTORY.write_text(text.replace(old, new, 1))
    if error is None:
        assert [v["commit"] for v in coverage_chart.collect(coverage_chart.history())["versions"]] == ["6982c3c", "b056276"]
        return
    with pytest.raises(SystemExit, match=error):
        coverage_chart.collect(coverage_chart.history())
