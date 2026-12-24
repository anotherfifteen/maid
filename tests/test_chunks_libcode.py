"""The last two items of the second review: long functions read in parts (C1, chunks.py) and
toolchain library code grouped into library tasks outside Go (U4, libcode.py, kbpack.py)."""

from __future__ import annotations

import json
import os
import shutil
import subprocess

import pytest

from conftest import CC
from maid import chunks, kb, libcode
from maid.binary import Binary
from maid.db import connect
from maid.inventory import inventory

LONG_C = r"""
#include <stdio.h>
#include <string.h>
int handle(int argc, char **argv) {
    int total = 0;
""" + "".join(
    f'    if (argc > {k} && strcmp(argv[{k % 3}], "opt{k}") == 0) {{ total += {k}; printf("option {k}: %d\\n", total); }}\n'
    for k in range(60)) + r"""
    return total;
}
int main(int argc, char **argv) { return handle(argc, argv) > 5; }
"""


@pytest.fixture(scope="module")
def long_bin(tmp_path_factory):
    if shutil.which(CC) is None:
        pytest.skip(f"{CC} not available")
    d = tmp_path_factory.mktemp("long")
    src = d / "long.c"
    src.write_text(LONG_C)
    out = str(d / "long")
    subprocess.run([CC, "-O1", "-fno-inline", "-o", out, str(src)], check=True)
    return out


def _handle(b):
    funcs = sorted((f for f in inventory(b) if f.kind == "func"), key=lambda f: f.hi - f.lo)
    return funcs[-1]


# ---------------------------------------------------------------- C1: chunked functions

def test_a_long_function_is_planned_in_parts_that_cover_it(long_bin):
    b = Binary(long_bin)
    f = _handle(b)
    parts = chunks.plan(b, f.lo, f.hi)
    assert len(parts) >= 3
    assert parts[0][0] == f.lo and parts[-1][1] == f.hi
    assert all(a[1] == b2[0] for a, b2 in zip(parts, parts[1:]))  # contiguous, no gaps or overlaps
    for lo, hi in parts:
        n = sum(1 for i in b.decode(lo, hi) if not i.pad)
        assert n <= chunks.PART + 16
    small = min((g for g in inventory(b) if g.kind == "func"), key=lambda g: g.hi - g.lo)
    assert chunks.plan(b, small.lo, small.hi) == []


def test_parts_are_read_whole_and_the_function_from_their_notes(long_bin, tmp_path):
    from maid.coordinator import Coordinator
    from maid.heuristic import HeuristicModel
    from maid.report import collect, markdown

    class Reader(HeuristicModel):
        name = "reader"  # any model but the rules: chunking is for prompts

        def judge(self, claim, evidence):
            return True

    db = str(tmp_path / "c.db")
    b = Binary(long_bin)
    f = _handle(b)
    Coordinator(db, b, Reader(), timeout=300, log=lambda *a: None).run()
    con = connect(db)
    rows = con.execute("SELECT id, kind, lo, hi, state, payload FROM tasks WHERE kind IN ('chunk', 'func')").fetchall()
    parts = [r for r in rows if r["kind"] == "chunk"]
    assert parts and all(r["state"] == "done" for r in parts)
    func = next(r for r in rows if r["kind"] == "func" and r["lo"] == f.lo)
    assert json.loads(func["payload"])["chunks"] == [r["id"] for r in parts]
    assert func["state"] == "done"
    # each part was shown whole
    for r in parts:
        shown = [json.loads(b)["shown"] for (b,) in con.execute(
            "SELECT body FROM thread WHERE task_id=? AND kind='comment'", (r["id"],)) if '"shown"' in b]
        assert shown and shown[-1] == 1.0, (r["id"], shown)
    # the function's task read the parts' notes, and its share is the parts'
    ev = [e for (b,) in con.execute("SELECT body FROM thread WHERE task_id=? AND kind='evidence'", (func["id"],))
          for e in json.loads(b)["ev"]]
    tools = {r["tool"] for r in (con.execute("SELECT tool FROM evidence WHERE ev_id=?", (e,)).fetchone() for e in ev) if r}
    assert "note.write" in tools and "disasm.range" not in tools
    data = collect(con)
    t = next(t for t in data["tasks"] if t["id"] == func["id"])
    assert t["shown"] == 1.0 and t["shown_insns"][0] == t["shown_insns"][1]
    assert "part 1 of" in markdown(data)


def test_rules_only_runs_are_not_chunked(long_bin, tmp_path):
    from maid.coordinator import Coordinator
    from maid.heuristic import HeuristicModel

    db = str(tmp_path / "r.db")
    Coordinator(db, Binary(long_bin), HeuristicModel(), timeout=300, log=lambda *a: None).run()
    assert connect(db).execute("SELECT COUNT(*) FROM tasks WHERE kind='chunk'").fetchone()[0] == 0


def test_a_function_whose_parts_are_blocked_still_runs(tmp_path):
    from maid.board import Board
    con = connect(str(tmp_path / "b.db"))
    board = Board(con)
    p1 = board.add("chunk", "0x10/1", 0x10, 0x20, 1, {"name": "sub_10 part 1 of 1", "func": "0x10", "part": 1, "parts": 1})
    f = board.add("func", "0x10", 0x10, 0x20, 1, {"name": "sub_10", "chunks": [p1]}, deps=[p1])
    con.execute("UPDATE tasks SET state='blocked' WHERE id=?", (p1,))
    con.commit()
    board.release_blocked_deps()
    row = con.execute("SELECT state, payload FROM tasks WHERE id=?", (f,)).fetchone()
    assert row["state"] == "backlog" and json.loads(row["payload"])["missing"] == [p1]


# ---------------------------------------------------------------- U4: library code outside Go

def test_library_names():
    assert libcode.by_name("_ZNSt6vectorIiSaIiEE17_M_realloc_insertEv") == "C++ standard library"
    assert libcode.by_name("__cxa_throw") == "C++ standard library"
    assert libcode.by_name("_ZN3std2io5stdio6_print17h0123456789abcdefE") == "Rust std"
    assert libcode.by_name("_RNvNtCsgczF5crJ4sT_3std3env4args") == "Rust std"
    assert libcode.by_name("_RNvCs7dYTvsOKYCs_1r4main") is None  # the program's own crate
    assert libcode.by_name("_ZN6myprog6decode17h0123456789abcdefE") is None
    assert libcode.by_name("__libc_start_main") == "C library"
    assert libcode.by_name("main") is None and libcode.by_name("decode_config") is None
    assert libcode.by_name("frame_dummy") == "C runtime start-up"


def _static_cxx(tmp_path, src: str, name: str) -> str | None:
    if shutil.which("g++") is None:
        return None
    p = tmp_path / f"{name}.cpp"
    p.write_text(src)
    out = str(tmp_path / name)
    r = subprocess.run(["g++", "-O2", "-static", str(p), "-o", out], capture_output=True)
    if r.returncode != 0:
        return None
    subprocess.run(["strip", "-o", out + ".strip", out], check=True)
    return out


CXX = r"""
#include <iostream>
#include <map>
#include <string>
#include <vector>
static unsigned mix(const std::string &s) { unsigned h = 2166136261u; for (char c : s) { h ^= (unsigned char)c; h *= 16777619u; } return h; }
int main(int argc, char **argv) {
    std::map<std::string, unsigned> m; std::vector<std::string> v(argv, argv + argc);
    for (auto &s : v) m[s] = mix(s);
    for (auto &kv : m) std::cout << kv.first << " " << std::hex << kv.second << "\n";
    return 0;
}
"""


@pytest.mark.skipif(not os.environ.get("MAID_SLOW"), reason="builds library packs and a static C++ program: MAID_SLOW=1")
def test_library_pack_groups_static_cxx_and_never_the_programs_own(tmp_path, monkeypatch):
    from maid import kbpack
    out = _static_cxx(tmp_path, CXX, "prog")
    if out is None:
        pytest.skip("no static g++")
    monkeypatch.setenv("MAID_KB", str(tmp_path / "kb.sqlite"))
    con = kb.connect(create=True)
    assert kbpack.build(con, "c", log=lambda *a: None) + kbpack.build(con, "cxx", log=lambda *a: None) > 1000
    b, named = Binary(out + ".strip"), Binary(out)
    funcs = [(f.lo, f.hi, f.name) for f in inventory(b) if f.kind == "func"]
    found = libcode.find(b, funcs, con)
    names = {f.lo: f.name for f in inventory(named) if f.kind == "func"}
    own = [lo for lo, _, _ in funcs if names.get(lo, "").startswith(("main", "_ZL3mix"))]
    assert own and not set(own) & set(found)
    assert len(found) > 0.9 * len(funcs)


def test_library_tasks_take_the_place_of_function_tasks(tmp_path, monkeypatch):
    """Without a knowledge base, a binary whose symbols name its library code: the coordinator
    groups those functions into library tasks, and lib.view lists why each one is library code."""
    out = _static_cxx(tmp_path, CXX, "named")
    if out is None:
        pytest.skip("no static g++")
    monkeypatch.setenv("MAID_KB", str(tmp_path / "none.sqlite"))
    from maid.coordinator import Coordinator
    from maid.heuristic import HeuristicModel
    db = str(tmp_path / "l.db")
    b = Binary(out)
    Coordinator(db, b, HeuristicModel(), timeout=600, log=lambda *a: None).run()
    con = connect(db)
    kinds = dict(con.execute("SELECT kind, COUNT(*) FROM tasks GROUP BY kind").fetchall())
    nfuncs = sum(1 for f in inventory(b) if f.kind == "func")
    assert kinds.get("library", 0) >= 1 and kinds.get("func", 0) < nfuncs / 2
    assert con.execute("SELECT COUNT(*) FROM tasks WHERE kind='func' AND json_extract(payload, '$.name')='main'"
                       ).fetchone()[0] == 1
    lib = json.loads(con.execute("SELECT v FROM meta WHERE k='library'").fetchone()[0])
    assert all(w.split(":")[0] in ("name", "kb", "path", "callers", "between") for w in lib.values())
    text = con.execute("SELECT text FROM evidence WHERE tool='lib.view' LIMIT 1").fetchone()[0]
    assert "source=libcode" in text and "why=" in text
    claims = [json.loads(b)["claim"]["claim"] for (b,) in con.execute(
        "SELECT th.body FROM thread th JOIN tasks t ON t.id=th.task_id WHERE t.kind='library' AND th.kind='claim'")]
    assert any("recognised as toolchain library code" in c for c in claims)
    assert con.execute("SELECT COUNT(*) FROM tasks WHERE state='blocked'").fetchone()[0] == 0


def test_main_loaded_through_the_got_is_never_library(tmp_path):
    """i386 PIE start-up code pushes main's address from a GOT slot: that slot's only reader is
    the entry function, which must not make main (and all it calls) library code."""
    if shutil.which("g++") is None:
        pytest.skip("g++ not available")
    from conftest import HERE
    exe = str(tmp_path / "shapes32")
    r = subprocess.run(["g++", "-m32", "-O1", "-o", exe, os.path.join(HERE, "fixtures", "shapes.cpp")],
                       capture_output=True)
    if r.returncode:
        pytest.skip("no 32-bit g++")
    b = Binary(exe)
    funcs = [(f.lo, f.hi, f.name) for f in inventory(b) if f.kind == "func"]
    found = libcode.find(b, funcs, None)
    assert not [n for lo, _, n in funcs if lo in found and libcode.by_name(n) is None]


def test_a_part_note_without_the_function_name_still_validates(tmp_path):
    """The rules restate a part's note as "In sub_x: ...". A model's note seldom names sub_x, and the
    validator wants every sub_ name grounded in what the claim cites: these were all rejected as rule
    bugs (85 on one C++ program, rebuild bench job 97). They now also cite the references record."""
    from maid.evidence import EvidenceStore
    from maid.heuristic import HeuristicModel
    from maid.validator import Validator

    store = EvidenceStore(connect(str(tmp_path / "p.db")), "0" * 64)
    refs = store.put("xrefs.to", "1", {"addr": "0x1080"}, "; references to 0x1080\n0x1200: call 0x1080 (in sub_1200)\n"
                     "total references=1", [])
    said = "If the input stream ends, the part prints the string \"error at load\" and returns"
    note = store.put("note.write", "1", {"task": 7, "claim": said}, f"{said} [kind=behavior; cites ev1]", {})
    named = store.put("note.write", "1", {"task": 8, "claim": "x"},
                      "sub_1080 part 2/3 sets the error flag when the stream ends [kind=behavior; cites ev2]", {})
    task = {"lo": 0x1080, "hi": 0x1400, "payload": {"chunks": [7, 8]}}
    recs = [store.get(e) for e in (refs, note, named)]
    out = HeuristicModel()._from_parts(task, recs)
    v = Validator(store)
    mine = [c for c in out if "error at load" in c["claim"] or "error flag" in c["claim"]]
    assert len(mine) == 2 and all(c["claim"].startswith("In sub_1080: ") for c in mine)
    for c in mine:
        assert v.check(c).ok, (c, v.check(c).errors)
    # with no references record, the claim says what the note says, without a name it cannot ground
    out = HeuristicModel()._from_parts(task, recs[1:2])
    assert out and out[0]["claim"] == said and v.check(out[0]).ok


# ---------------------------------------------------------------- pseudo-C for each part of a long function

def _export(b, f, parts, tmp_path, their_base=0x100000):
    """A decompiler export for f whose C has two lines of code in every part, under an `if`."""
    rva = lambda a: f"{a - b.image_base:#x}"
    lines = [[None, ""], [None, f"int FUN_{their_base + f.lo - b.image_base:08x}(int param_1)"], [None, "{"],
             [None, "  int iVar1;"], [rva(f.lo), "  if (param_1 != 0) {"]]
    for k, (lo, _hi) in enumerate(parts):
        lines += [[rva(lo), f"    DAT_{their_base + 0x4000 + k:08x} = {k};"], [None, "    else {"],
                  [rva(lo), f"      FUN_{their_base + parts[0][0] - b.image_base:08x}({k});"], [None, "    }"]]
    lines += [[None, "  }"], [rva(parts[-1][0]), f'  puts("FUN_{their_base + f.lo - b.image_base:08x} \\"DAT_{their_base + 0x4000:08x}");'],
              [rva(parts[-1][0]), "  x = " + " + ".join(["1"] * 300) + ";"], [rva(parts[-1][0]), "  return 0;"], [None, "}"]]
    path = tmp_path / "long.json"
    path.write_text(json.dumps({"tool": "Ghidra 11.0.3", "sha256": b.sha256, "image_base": f"{their_base:#x}",
                                "functions": [{"rva": rva(f.lo), "name": f"FUN_{their_base + f.lo - b.image_base:08x}",
                                               "c": "\n".join(t for _, t in lines), "lines": lines}]}))
    return str(path)


def test_each_part_of_a_long_function_gets_its_own_lines_of_the_pseudo_c(long_bin, tmp_path):
    from maid import decompiled
    from maid.agent import build_messages, shown_evidence
    from maid.evidence import EvidenceStore
    from maid.roles import make_context
    from maid.tools import Tools

    b = Binary(long_bin)
    f = _handle(b)
    parts = chunks.plan(b, f.lo, f.hi)
    store = EvidenceStore(connect(str(tmp_path / "p.db")), b.sha256)
    assert decompiled.import_file(store, b, _export(b, f, parts, tmp_path)) == 1
    whole = store.get(decompiled.find(store, f.lo))
    # the decompiler's rebased names become maid's: the C names the function the listing names
    assert f"sub_{f.lo:x}(int param_1)" in whole["text"] and f"sub_{parts[0][0]:x}(1);" in whole["text"]
    assert f"DAT_{b.image_base + 0x4001:x} = 1;" in whole["text"]
    # a string literal is the program's data: the names inside it are not rewritten, escaped quotes included
    assert f'puts("FUN_{0x100000 + f.lo - b.image_base:08x} \\"DAT_{0x104000:08x}");' in whole["text"]
    assert "  x = " + " + ".join(["1"] * 300) + ";" in whole["text"]  # a long line is kept whole
    lo, hi = parts[1]
    ev = decompiled.part(store, f.lo, lo, hi, 2, len(parts))
    rec = store.get(ev)
    assert rec["tool"] == "func.decompile" and (rec["lo"], rec["hi"]) == (lo, hi)
    text = rec["text"]
    assert "= 1;" in text and "(1);" in text and "= 0;" not in text and "= 2;" not in text  # its lines only
    assert "if (param_1 != 0) {" in text  # under the condition it runs on, though that line is part 1's
    assert "else {" in text and "int iVar1;" not in text and "  ..." in text
    assert decompiled.find(store, f.lo) == whole["ev_id"]  # a part's record never stands in for the function's
    # the part's task shows it first, with the reading rules; the function's own task gets the whole C
    task = {"id": 7, "kind": "chunk", "lo": lo, "hi": hi, "attempts": 1,
            "payload": {"func": f"{f.lo:#x}", "part": 2, "parts": len(parts)}}
    ctx = make_context(Tools(b, store), task)
    shown, _ = shown_evidence(ctx)
    assert shown[0][0] == ev and "decompiler's C" in build_messages(ctx)[1]["content"]
    assert decompiled.part(store, f.lo, f.hi, f.hi + 16, 9, 9) is None  # no line of the C lies there


def test_a_part_without_line_addresses_gets_no_pseudo_c(long_bin, tmp_path):
    from maid import decompiled
    from maid.evidence import EvidenceStore

    b = Binary(long_bin)
    f = _handle(b)
    parts = chunks.plan(b, f.lo, f.hi)
    path = tmp_path / "old.json"  # an export from before `lines`: the whole function's C still imports
    path.write_text(json.dumps({"tool": "Ghidra 11.0.3", "sha256": b.sha256, "functions": [
        {"rva": f"{f.lo - b.image_base:#x}", "name": f"FUN_{0x100000 + f.lo - b.image_base:08x}",
         "c": f"int FUN_{0x100000 + f.lo - b.image_base:08x}(void) {{ return 0; }}"}]}))
    store = EvidenceStore(connect(str(tmp_path / "o.db")), b.sha256)
    assert decompiled.import_file(store, b, str(path)) == 1
    assert f"sub_{f.lo:x}(void)" in store.get(decompiled.find(store, f.lo))["text"]  # base read off the name
    assert decompiled.part(store, f.lo, *parts[0], 1, len(parts)) is None


def test_a_wrapped_condition_is_kept_whole_as_a_guard():
    from maid.decompiled import _guards

    lines = [[None, "void f(void)"], [None, "{"], [1, "  if ((x != 0) &&"], [1, "     (y != 0)) {"], [2, "    a();"],
             [None, "  }"], [None, "  else {"], [3, "    if ((p == 1) ||"], [3, "        (q == 2)) {"], [4, "      b();"]]
    assert sorted(_guards(lines, 4)) == [2, 3]
    assert sorted(_guards(lines, 9)) == [2, 3, 6, 7, 8]  # its own wrapped if, the else, and the else's wrapped if


def test_the_judge_reads_the_pseudo_c_only_when_switched_on(long_bin, tmp_path, monkeypatch):
    from maid import codejudge, decompiled
    from maid.evidence import EvidenceStore

    b = Binary(long_bin)
    f = _handle(b)
    parts = chunks.plan(b, f.lo, f.hi)
    store = EvidenceStore(connect(str(tmp_path / "j.db")), b.sha256)
    decompiled.import_file(store, b, _export(b, f, parts, tmp_path))
    lo, hi = parts[1]
    part = {"id": 1, "kind": "chunk", "lo": lo, "hi": hi, "payload": {"func": f"{f.lo:#x}", "part": 2, "parts": len(parts)}}
    whole = {"id": 2, "kind": "func", "lo": f.lo, "hi": f.hi, "payload": {}}
    claim = {"claim": "x", "cites": []}
    assert codejudge.pseudo_c(store, part) == [] and not codejudge.evidence(store, part, claim, [], 9000).startswith(codejudge.C_HEAD)
    monkeypatch.setattr(codejudge, "USE_C", True)
    text = codejudge.evidence(store, part, claim, [], 9000)
    assert text.startswith(codejudge.C_HEAD) and "= 1;" in text and "= 2;" not in text
    assert "= 2;" in codejudge.pseudo_c(store, whole)[0]  # the function's own task: the whole C
    assert codejudge.pseudo_c(store, {"id": 3, "kind": "flow", "lo": f.lo, "hi": f.hi}) == []
    assert codejudge.messages(text, "x", codejudge.RIGHT)[0]["content"].endswith(codejudge.C_NOTE)
    assert codejudge.messages("0x1: ret", "x", codejudge.RIGHT)[0]["content"] == codejudge.SYSTEM
