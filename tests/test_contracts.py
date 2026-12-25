"""Computed contracts (contracts.py) against the functions themselves: compiled here, called with many inputs."""

import ctypes
import os
import platform
import random
import re
import shutil
import subprocess
import sys

import pytest
from conftest import CC, HERE

from maid import contracts
from maid import symex as sx
from maid.binary import open_binary
from maid.dataflow import In, Ways, simplest

SRC = os.path.join(HERE, "fixtures", "contracts.c")


@pytest.fixture(scope="module", params=["-O0", "-O1", "-O2", "-Os"])
def lib(request, tmp_path_factory):
    if shutil.which(CC) is None:
        pytest.skip("no C compiler")
    out = str(tmp_path_factory.mktemp("contracts") / "lib.so")
    whole = ["-fno-ipa-cp"] if "gcc" in CC else []  # no copies of a function made for one caller
    subprocess.run([CC, request.param, "-fPIC", "-shared", "-fno-inline", "-fno-semantic-interposition", *whole, "-o", out, SRC], check=True)
    p, cs = contracts.compute(open_binary(out))
    return ctypes.CDLL(out), {c.name: c for c in cs}, p, request.param


class Unknown(Exception):
    pass


def value(x, args, c, mem):
    """An expression's value for one call: args are the argument registers, mem reads memory as it was."""
    env = {}
    for n in x.syms():
        if n.endswith("0") and n[:-1] in args:
            env[n] = args[n[:-1]] & sx.mask(64)
        elif n in c.words.flow.ex.loads:
            a, size, _ = c.words.flow.ex.loads[n]
            env[n] = mem(value(a, args, c, mem), size, c.words.b)
        else:
            raise Unknown(n)
    return sx.ev(x, sx.Env(1, env))


def holds(q, args, c, mem):
    """True, False, or None when it hangs on something this test cannot work out (a loop, a call)."""
    if isinstance(q, Ways):
        ways = [[holds(k, args, c, mem) for k, _ in w] for w in q.ways]
        return True if any(all(k is True for k in w) for w in ways) else False if all(False in w for w in ways) else None
    try:
        v = value(q.value if isinstance(q, In) else q, args, c, mem)
    except Unknown:
        return None
    return q.holds(v) if isinstance(q, In) else bool(v)


def read(a, size, b=None):
    if b is not None and b.section_for(a) is not None:  # a table in the file
        return int.from_bytes(b.read(a, size), "little")
    if a < 0x1000:  # a null pointer: the branch that keeps it from being followed is said too
        raise Unknown(a)
    return int.from_bytes(ctypes.string_at(a, size), "little")


def check(lib, name, inputs, bits=32, ctypes_args=None, mem=read):
    so, cs, p, _ = lib
    c, fn = cs[name], getattr(so, name)
    fn.restype = {8: ctypes.c_uint8, 32: ctypes.c_uint32, 64: ctypes.c_uint64}[bits]
    if ctypes_args:
        fn.argtypes = ctypes_args
    rows = [f for f in c.facts if f.kind == "return"]
    assert rows, c.lines
    sure = 0
    for a in inputs:
        regs = dict(zip(p.regs, a))
        got = fn(*a)
        fits, others = False, 0
        for f in rows:
            ok = [holds(q, regs, c, mem) for q, _ in f.conds]
            if False in ok:
                continue
            try:
                v = value(f.value, regs, c, mem) & sx.mask(bits)
            except Unknown:
                fits = True
                continue
            fits |= v == got
            others += v != got
        assert fits or not c.known["outputs"], (name, a, got, c.lines)  # what came back is among the results allowed here
        sure += not others  # and it allows nothing else
    return c, sure


R = random.Random(7)
SMALL = [R.randrange(-60, 130) for _ in range(150)] + [0, 1, -1, 2**31 - 1, -2**31]


def pairs(n=300):
    return [(R.choice(SMALL), R.choice(SMALL)) for _ in range(n)]


def test_results_and_their_conditions_hold_for_every_input(lib):
    n = 0
    for name, inputs, bits in [
            ("clamp", [(R.choice(SMALL), 0, R.randrange(0, 90)) for _ in range(300)], 32),
            ("kind_of", [(v,) for v in range(-5, 130)], 32),
            ("dense", [(v,) for v in range(-5, 30)], 32), ("is_digit", [(v,) for v in range(0, 127)], 8),
            ("tens", [(v & 0xFFFFFFFF,) for v in SMALL], 32), ("last_digit", [(v & 0xFFFFFFFF,) for v in SMALL], 32),
            ("days", [(v,) for v in range(1890, 2110)], 32), ("nested", pairs(), 32), ("low", [(v,) for v in SMALL], 8)]:
        n += check(lib, name, inputs, bits)[1]
    check(lib, "sign", [(v,) for v in SMALL] + [(2**40,), (-2**40,)], 32, [ctypes.c_long])
    check(lib, "mix", pairs(), 64, [ctypes.c_long, ctypes.c_long])
    assert n > 1000 or lib[3] == "-O0"


class Item(ctypes.Structure):
    _fields_ = [("kind", ctypes.c_int), ("size", ctypes.c_long), ("name", ctypes.c_char * 16), ("next", ctypes.c_void_p)]


def test_conditions_on_memory_the_arguments_point_to(lib):
    keep = [Item(R.choice((1, 2, 2, 3)), R.choice((0, 5, 64, 65, 900))) for _ in range(60)]
    check(lib, "size_ok", [(ctypes.addressof(i),) for i in keep] + [(0,)], 32, [ctypes.c_void_p])
    text = [ctypes.create_string_buffer(t) for t in (b"", b"a", b"ab", b"-x", b"--", b"zzz")]
    addrs = [ctypes.addressof(t) for t in text]
    check(lib, "first_is", [(a, ord(ch)) for a in addrs for ch in "a-z"], 32, [ctypes.c_void_p, ctypes.c_int])
    check(lib, "count", [(a, ord(ch)) for a in addrs for ch in "a-z"], 32, [ctypes.c_void_p, ctypes.c_int])


def test_arguments_are_counted(lib):
    _, cs, p, _ = lib
    for name, n in {"clamp": 3, "sign": 1, "nested": 2, "size_ok": 1, "count": 2, "set_verbose": 1, "push": 2, "swap": 2, "fatal": 2,
                    "seven": 7}.items():
        assert cs[name].nargs == n and cs[name].known["inputs"], (name, cs[name].lines)
    assert "any number after" in cs["sum"].inputs[0] and "1 named argument" in cs["sum"].inputs[0]
    assert "floating-point values in xmm0" in cs["half"].inputs[0]
    assert "floating-point values in xmm0" in cs["square"].inputs[0]  # mulsd xmm0, xmm0 reads it, unlike pxor xmm0, xmm0


@pytest.mark.parametrize("opt", ["-O0", "-O2"])
def test_arguments_are_counted_in_avx_code(tmp_path, opt):
    """vdivsd is divsd: Ubuntu's compiler for newer processors writes nothing else."""
    if shutil.which(CC) is None:
        pytest.skip("no C compiler")
    out = str(tmp_path / "lib.so")
    subprocess.run([CC, opt, "-mavx2", "-fPIC", "-shared", "-fno-inline", "-o", out, SRC], check=True)
    cs = {c.name: c for c in contracts.compute(open_binary(out))[1]}
    assert "floating-point values in xmm0" in cs["half"].inputs[0] and "floating-point values in xmm0" in cs["square"].inputs[0]
    assert cs["clamp"].nargs == 3 and "floating-point" not in cs["clamp"].inputs[0]


def test_writes_calls_and_endings_are_said(lib):
    _, cs, _, opt = lib
    text = "\n".join(cs["set_verbose"].lines)
    assert "writes verbose = arg1" in text and re.search(r"writes limit = 0, only when arg1 (> 1|>= 2)", text), text
    f = "\n".join(cs["fatal"].lines)
    assert "never returns" in f and "exit(arg2)" in f and '"fatal: %s\\n"' in f, f
    assert cs["fatal"].never_returns
    push = "\n".join(cs["push"].lines)
    assert re.search(r"fatal\(\"out of memory\", 3\), only when (malloc\(\d+\)|r1) == 0", push), push
    s = "\n".join(cs["swap"].lines)
    assert "writes dword[arg1] = dword[arg2]" in s and "writes dword[arg2] = old dword[arg1]" in s, s


@pytest.mark.skipif(platform.machine() != "x86_64" or sys.platform != "linux", reason="x86-64 Linux code")
def test_a_write_the_stepper_does_not_model_is_not_missed(tmp_path):
    if shutil.which(CC) is None:
        pytest.skip("no C compiler")
    out = str(tmp_path / "hidden.so")
    subprocess.run([CC, "-O2", "-fPIC", "-shared", "-o", out, os.path.join(HERE, "fixtures", "hidden.c")], check=True)
    dll, cs = ctypes.CDLL(out), {c.name: c for c in contracts.compute(open_binary(out))[1]}
    for name in ("vec", "masked", "x87", "saved", "strings", "swapped", "kernel"):
        room = (ctypes.c_int * 256)()
        got = getattr(dll, name)(ctypes.byref(room, -ctypes.addressof(room) % 16))
        text = "\n".join(cs[name].lines)
        said = re.search(r": returns (\S+)$", text, re.M)
        assert got != 1 and (said is None or said[1] in (str(got), "dword[arg1]")), (got, text)
    text = "\n".join(cs["kernel"].lines)
    assert "asks the kernel directly (syscall)" in text and "nothing is left out" not in text and "at least" in text, text
    for name in ("below", "above", "minus", "top"):
        f = getattr(dll, name)
        f.restype = ctypes.c_long
        said = re.search(r": returns (\S+)$", "\n".join(cs[name].lines), re.M)[1]
        assert (int(said, 0) - f()) % (1 << (32 if name == "top" else 64)) == 0, (name, said, f())


def test_every_line_has_an_address_and_no_mark_is_left(lib):
    for c in lib[1].values():
        for ln in c.lines:
            assert ln.startswith((";", "0x")), ln
            assert not re.search(r"[\x01-\x08]", ln), ln


def test_simplest_drops_what_decides_nothing():
    a, b = sx.cmp("slt", sx.S("a", 32), sx.C(5, 32)), sx.cmp("slt", sx.S("b", 32), sx.C(5, 32))
    na, nb = sx.lnot(a), sx.lnot(b)
    assert simplest([[(a, 1)], [(na, 1)]]) == [[]]
    assert simplest([[(a, 1), (b, 2)], [(a, 1), (nb, 2)]]) == [[(a, 1)]]
    assert simplest([[(a, 1)], [(na, 1), (b, 2)]]) == [[(a, 1)], [(b, 2)]]


def test_a_function_too_large_or_out_of_time_is_skipped_not_guessed(elf_pair):
    p, cs = contracts.compute(open_binary(elf_pair[0]), deadline=0)
    assert p.skipped and not any(c.full for c in cs)


@pytest.mark.parametrize("opt", ["-O0", "-O1", "-O2", "-Os"])
def test_a_register_pushed_to_align_the_stack_is_not_an_argument(opt, tmp_path):
    """`push rdx ... pop rax; ret` (gcc -Os): rdx is saved, never read, and comes back in rax of a function
    that returns nothing."""
    if shutil.which(CC) is None:
        pytest.skip("no C compiler")
    out = str(tmp_path / "lib.so")
    whole = ["-fno-ipa-cp"] if "gcc" in CC else []
    subprocess.run([CC, opt, "-fPIC", "-shared", "-fno-inline", "-fno-semantic-interposition", *whole, "-o", out,
                    os.path.join(HERE, "fixtures", "padding.c")], check=True)
    _, cs = contracts.compute(open_binary(out))
    by = {c.name: c for c in cs}
    assert "takes 1 argument: arg1 (rdi)" in by["skipws"].inputs[0], by["skipws"].lines
    assert "takes 2 arguments: arg1 (rdi), arg2 (esi)" in by["fill"].inputs[0], by["fill"].lines


def test_a_switch_value_is_counted_from_where_the_table_read_starts():
    """figlet's UTF-8 writer (clang -O1): the table read is at 0xa640 + v*4 and the table found begins at 0xa654,
    so its first entry is taken when v == 5. Counting entries from 0 put "v == 0" on what runs when v == 5."""
    from types import SimpleNamespace

    from maid.dataflow import Flow

    v, name = sx.S("?rbx~0x8957"), "?[t]@0x898d"

    def flow(addr):
        return SimpleNamespace(ex=SimpleNamespace(loads={name: (addr, 4, 0x898d)}))
    plain = sx.add(sx.mul(v, sx.C(4, 64)), sx.C(0xA640, 64))
    assert Flow._switched(flow(plain), sx.S(name), 0xA654) == (v, 5)
    assert Flow._switched(flow(plain), sx.S(name), 0xA640) == (v, 0)
    assert Flow._switched(flow(plain), sx.S(name), 0xA642) is None  # not a whole number of entries apart
    based = sx.add(sx.S("?r9~0x8976"), sx.mul(v, sx.C(4, 64)))
    assert Flow._switched(flow(based), sx.S(name), 0xA654) == (v, 0)  # a register holds the table's address: as before
    off = sx.add(based, sx.C(-4 & (1 << 64) - 1, 64))
    assert Flow._switched(flow(off), sx.S(name), 0xA654) is None  # counted from a place the read does not give
