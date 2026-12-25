"""What a computed contract says in words, read back as numbers and held against the function itself (contracts.py, words.py)."""

import ctypes
import os
import random
import re
import shutil
import subprocess

import pytest
from conftest import CC, HERE
from wordeval import V, results

from maid import contracts
from maid.binary import open_binary

INT, UINT, LONG, ULONG = ctypes.c_int32, ctypes.c_uint32, ctypes.c_int64, ctypes.c_uint64


@pytest.fixture(scope="module", params=["-O0", "-O1", "-O2", "-Os"])
def lib(request, tmp_path_factory):
    if shutil.which(CC) is None:
        pytest.skip("no C compiler")
    d, whole, out = tmp_path_factory.mktemp("wording"), ["-fno-ipa-cp"] if "gcc" in CC else [], {}
    for name in ("wording", "contracts"):
        so = str(d / (name + ".so"))
        subprocess.run([CC, request.param, "-fPIC", "-shared", "-fno-inline", "-fno-semantic-interposition", *whole, "-o", so,
                        os.path.join(HERE, "fixtures", name + ".c")], check=True)
        p, cs = contracts.compute(open_binary(so))
        out[name] = ctypes.CDLL(so), {c.name: c for c in cs}, p.b
    return out


def said(lib, name, which="wording"):
    return "\n".join(lib[which][1][name].lines)


R = random.Random(11)
EDGES = [0, 1, -1, 2, 5, 7, 8, 9, 10, 48, 57, 58, 97, 127, 128, 200, 255, 256, -3, -4, -128, -70000, -70001, 70000, 2**31 - 1, -2**31, 2**31, 2**32 - 1,
         2**32, 2**40, -2**40, 2**63 - 1, -2**63]

# library, function, what it takes, what it returns
PURE = [("contracts", "clamp", [INT] * 3, INT), ("contracts", "sign", [LONG], INT), ("contracts", "kind_of", [INT], INT),
        ("contracts", "dense", [INT], INT), ("contracts", "tens", [UINT], UINT), ("contracts", "last_digit", [UINT], INT),
        ("contracts", "days", [INT], INT), ("contracts", "nested", [INT] * 2, INT), ("contracts", "mix", [LONG] * 2, LONG),
        ("wording", "tenth", [LONG], LONG), ("wording", "utenth", [ULONG], ULONG), ("wording", "high", [ULONG] * 2, ULONG),
        ("wording", "above", [UINT] * 2, INT), ("wording", "widened", [UINT, LONG], INT), ("wording", "pick", [INT], INT),
        ("wording", "far_below", [INT], INT), ("wording", "ushift", [UINT], UINT), ("wording", "divided", [UINT] * 2, INT)]
NEWER = [("wording", "rotated", [UINT], UINT), ("wording", "moved_down", [LONG, INT], LONG), ("wording", "moved_up", [ULONG, INT], ULONG),
         ("wording", "without", [UINT] * 2, UINT), ("wording", "lowest_bit", [UINT], UINT), ("wording", "one_bit", [UINT], INT)]


def newer() -> list:
    """The functions of NEWER, on a processor that has their instructions."""
    try:
        with open("/proc/cpuinfo") as f:
            return NEWER if " bmi2 " in f.read().replace("\n", " ") else []
    except OSError:
        return []


def test_a_result_and_its_condition_in_words_are_what_the_function_does(lib):
    known, todo = 0, PURE + newer()
    for which, name, takes, gives in todo:
        so, cs, b = lib[which]
        fn, c = getattr(so, name), cs[name]
        fn.argtypes, fn.restype = takes, gives
        width = {f"arg{k}": 32 if reg[0] == "e" or reg.endswith("d") else 64 for k, reg in re.findall(r"arg(\d) \((\w+)\)", "\n".join(c.inputs))}
        for _ in range(120):
            args = [t(R.choice([R.choice(EDGES), R.randrange(-20, 140)])) for t in takes]
            if name == "divided" and not args[1].value:
                continue
            got, bits = fn(*args), ctypes.sizeof(gives) * 8
            names = {f"arg{k + 1}": V(a.value, width.get(f"arg{k + 1}", 32)) for k, a in enumerate(args)}
            rows = results(c.lines, names)
            assert rows or not c.known["outputs"], c.lines
            fits = [v is None or v.at(bits, True) == got & (1 << bits) - 1 for _, v in rows]
            assert any(fits) or not c.known["outputs"], (name, [a.value for a in args], got, c.lines)
            known += any(v is not None and ok for (_, v), ok in zip(rows, fits))
    assert known > 120 * len(todo) * 0.8, known


def rows(lib, name, kind, which="wording"):
    return [ln.split(": ", 1)[1] for ln in said(lib, name, which).splitlines() if re.match(rf"0x\w+: {kind}", ln)]


def test_what_a_loop_leaves_is_not_put_down_to_its_last_time_round(lib):
    """found = 1 for any element that is equal: not only when the last one looked at is."""
    for name in ("any_equal", "last_negative"):
        got = rows(lib, name, "(?:returns|leaves in eax)")
        assert got and all(not re.search(r"only when .*(?:word\[|arg3|< 0\b)", r) for r in got), got


def test_a_structure_on_the_stack_and_a_floating_result(lib):
    text = said(lib, "from_box")
    assert re.search(r"takes 1 argument in registers and \d+ bytes or more on the stack.*: arg1 \(edi\)", text), text
    assert re.search(r"(?:returns|leaves in eax) (?:dword\[stack \+ 0xc\] \+ arg1|arg1 \+ dword\[stack \+ 0xc\])", text), text
    text = said(lib, "squared")
    assert "xmm0" in rows(lib, "squared", "takes")[0] and "it writes xmm0" in text and "sets no result\n" not in text, text


def test_a_result_kept_through_another_call_is_still_the_first_ones(lib):
    text = said(lib, "keeps")
    assert re.search(r"(?:returns|leaves in eax) (?:scaled\(arg1\)|r1)$", text, re.M) and "quiet() returns" not in text, text


def test_a_value_read_before_it_was_changed_is_called_old(lib):
    text = said(lib, "swap_old")
    assert re.search(r"(?:returns|leaves in eax) old g$", text, re.M) and re.search(r"writes g = (?:h \+ arg1|arg1 \+ h)$", text, re.M), text
    text = said(lib, "was_nine")
    assert re.search(r'call puts\("nine"\), only when old dword\[arg1\] == 9$', text, re.M), text


def test_bytes_are_unsigned_unless_said_to_be_signed(lib):
    b = lib["wording"][2]
    for name, var, values in (("byte_high", "ub", (0, 200, 201, 255)), ("byte_low", "sb", (0, 127, -3, -4, -128))):
        so = lib["wording"][0]
        cell, fn = (ctypes.c_uint8 if var == "ub" else ctypes.c_int8).in_dll(so, var), getattr(so, name)
        for v in values:
            cell.value = v
            c = lib["wording"][1][name]
            got = results(c.lines, {var: V(v & 0xFF, 32)})
            assert any(r is not None and r.at(32) == fn() for _, r in got), (v, fn(), c.lines, b.path)
        cell.value = 0


def test_a_call_through_a_table_reads_the_table(lib):
    text = said(lib, "by_table")
    assert re.search(r"call \(\*qword\[(?:&?steps|&?data_\w+|arg1\*8|\(?\w+)[^\n]*arg", text) and "r1*8" not in text, text


def test_a_search_takes_its_three_arguments(lib):
    assert "takes 3 arguments: arg1 (rdi), arg2 (esi), arg3 (edx)" in said(lib, "search")
