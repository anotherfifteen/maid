"""The computed record for one part of a long function (values.part_lines, `--values on`)."""

from __future__ import annotations

import re
import shutil
import subprocess

import pytest

from conftest import CC
from maid import chunks, symex, values
from maid.agent import shown_addrs, shown_evidence
from maid.binary import Binary
from maid.db import connect, set_meta
from maid.evidence import EvidenceStore
from maid.glosses import arity
from maid.inventory import inventory
from maid.roles import make_context
from maid.tools import Tools

SRC = r"""
#include <stdio.h>
#include <string.h>
int handle(int argc, char **argv, FILE *out) {
    int total = 0;
    size_t n = strlen(argv[0]);
    if (n > 100) goto end;
""" + "".join(f'    if (argc > {k} && strcmp(argv[{k % 3}], "opt{k}") == 0) {{ total += {k}; fprintf(out, "{k} %d\\n", total); }}\n'
              for k in range(60)) + r"""
end:
    fclose(out);
    return total + (int)n;
}
int main(int argc, char **argv) { return handle(argc, argv, stdout) > 5; }
"""


@pytest.fixture(scope="module")
def parts(tmp_path_factory):
    if shutil.which(CC) is None:
        pytest.skip(f"{CC} not available")
    d = tmp_path_factory.mktemp("part")
    (d / "p.c").write_text(SRC)
    subprocess.run([CC, "-O1", "-fno-inline", "-o", str(d / "p"), str(d / "p.c")], check=True)
    b = Binary(str(d / "p"))
    f = max((i for i in inventory(b) if i.kind == "func"), key=lambda i: i.hi - i.lo)
    return b, f, chunks.plan(b, f.lo, f.hi), d


def _tools(b, d, name, on="on"):
    con = connect(str(d / f"{name}.db"))
    set_meta(con, "values", on)
    return Tools(b, EvidenceStore(con, b.sha256))


def test_each_part_gets_only_its_own_calls_and_branches(parts):
    b, f, ps, d = parts
    assert len(ps) >= 3
    tools = _tools(b, d, "own")
    for lo, hi in ps:
        rec = tools.store.get(tools.part_view(f.lo, lo, hi))
        assert (rec["lo"], rec["hi"]) == (lo, hi) and len(rec["text"]) <= values.PART_CHARS + 60
        body = rec["text"].split("; its blocks and branches:")[1]
        for ln in body.splitlines():
            if m := re.match(r"(0x[0-9a-f]+):", ln):
                assert lo <= int(m[1], 16) < hi, ln


def test_a_part_is_told_which_outside_branch_leads_into_it(parts):
    b, f, ps, d = parts
    tools = _tools(b, d, "into")
    far = 0
    for lo, hi in ps[1:]:
        head = tools.store.get(tools.part_view(f.lo, lo, hi))["text"].split("; its blocks and branches:")[0]
        outside = [int(m, 16) for m in re.findall(r"^(0x[0-9a-f]+): (?:if|goto)", head, re.M)]
        assert all(not lo <= a < hi for a in outside)
        assert not outside or "lead into this part" in head
        far += any(ps[0][0] <= a < ps[0][1] for a in outside)
    assert far  # `if (n > 100) goto end` leaves the first part for a later one


def test_entry_values_are_those_every_path_agrees_on(parts):
    b, f, ps, _ = parts
    ex = symex.Executor(b)
    paths = ex.run(f.lo, f.lo, f.hi)
    got = values.entry_values(paths, ps[1][0])
    shown = {symex.show(v) for v in got.values() if not v.opaque}
    assert "rsi0" in shown  # argv is kept in a callee-saved register for the whole function
    # total differs between paths, so nothing is said about the register that holds it
    states = [dict(p.calls[0].regs) for p in paths if p.calls]
    assert states and all(r not in got or got[r] is not None for r in states[0])
    assert values.entry_values(paths, f.hi + 0x1000) == {}


def test_a_register_a_call_may_overwrite_is_not_reported(parts):
    b, f, ps, _ = parts
    paths = symex.Executor(b).run(f.lo, f.lo, f.hi)
    after = next(i.end for i in b.decode(f.lo, f.hi) if i.flow == "call")  # after strlen(argv[0])
    got = values.entry_values(paths, after)
    assert symex.show(got["rax"]).startswith("ret@")
    assert "rdi" not in got or got["rdi"].opaque or symex.show(got["rdi"]).startswith("?")


def test_known_imports_list_the_arguments_they_take_and_no_more(parts):
    b, f, _, d = parts
    assert (arity("strcmp@plt"), arity("fclose"), arity("printf"), arity("sub_1170"), arity("mmap")) == (2, 1, None, None, 6)
    lines, _ = values.render(b, f, symex.Executor(b))
    cmp_lines = [ln for ln in lines if "call strcmp" in ln]
    assert cmp_lines and all("3rd" not in ln and "4th" not in ln for ln in cmp_lines)


def test_a_part_task_holds_the_record_only_when_the_run_asks_and_still_shows_its_code(parts):
    b, f, ps, d = parts
    lo, hi = ps[1]
    task = {"id": 1, "kind": "chunk", "key": "k", "lo": lo, "hi": hi, "attempts": 1,
            "payload": {"name": "x", "section": ".text", "func": f"{f.lo:#x}", "part": 2, "parts": len(ps)}}
    for on in ("off", "on"):
        tools = _tools(b, d, f"task{on}", on)
        ctx = make_context(tools, task)
        assert ("values.view" in {tools.store.get(e)["tool"] for e in ctx.evidence}) == (on == "on")
        shown, _ = shown_evidence(ctx)
        assert shown_addrs(ctx, shown) == {i.addr for i in b.decode(lo, hi)}  # the record pushes no code out
