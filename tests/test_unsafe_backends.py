"""The memory-safe switch (src/maid/unsafe/): off only with the user's confirmation, a warning every
run, flagged samples kept safe, and each optional C/C++ backend wired where it adds value. Backends
that are not installed are skipped: none of them is a dependency."""

import os
import re
import subprocess

import pytest

from conftest import CC
from maid import authority, unsafe
from maid.binary import open_binary
from maid.cli import main


class User(authority.Terminal):
    def ask(self, prompt):
        return re.search(r"Type (\d{6})", prompt)[1]


@pytest.fixture(autouse=True)
def _safe_after(monkeypatch):
    monkeypatch.delenv(unsafe.ENV, raising=False)
    monkeypatch.delenv(unsafe.USER_ENV, raising=False)
    monkeypatch.setattr(unsafe, "_warned", False)  # once per process: another test file may have had it
    yield
    unsafe.turn_on()


def _off(binary=None, how="off"):
    authority.grant(unsafe.ACTION, terminal=User())
    assert unsafe.apply(how, binary) == 0


def test_cli_refuses_without_the_user(elf_pair, capsys):
    assert main(["--memory-safe", "off", "xcheck", elf_pair[1]]) == 3
    assert "memory-safe-off needs your confirmation" in capsys.readouterr().err
    assert not unsafe.enabled()


def test_xcheck_needs_the_switch_off(elf_pair, capsys):
    assert main(["xcheck", elf_pair[1]]) == 2
    assert "needs memory safety off" in capsys.readouterr().err


def test_off_warns_and_says_maid_aims_to_be_memory_safe(elf_pair, capsys):
    _off(open_binary(elf_pair[1]))
    err = capsys.readouterr().err
    assert unsafe.enabled() and "maid is aimed to be memory safe" in err and "unsafe for analysis purposes" in err


def test_flagged_sample_stays_memory_safe(elf_pair, tmp_path, capsys):
    named = tmp_path / ("ab" * 32)  # named like a malware-repository download
    named.write_bytes(open(elf_pair[1], "rb").read())
    b = open_binary(str(named))
    _off(b)
    assert not unsafe.enabled()
    assert "stays ON for this sample" in capsys.readouterr().err
    _off(b, "off-flagged")
    assert unsafe.mode() == "off-flagged"


def test_doctor_lists_backends():
    from maid import doctor
    rows = {w: d for _, w, d in doctor.checks()}
    for name in unsafe.BACKENDS:
        assert f"{name} (optional, unsafe)" in rows


# --------------------------------------------------------------------------------- z3
def test_z3_finds_what_sampling_misses_and_proves(elf_pair):
    pytest.importorskip("z3")
    from maid import symex as sx
    x = sx.S("rdi0", 32)
    p = sx.cmp("ne", sx.shift("lshr", x, sx.C(8, 32)), sx.C(2, 32))  # false only for 512..767
    assert sx.always(p) is True  # sampling alone
    _off(open_binary(elf_pair[1]))
    sx._SMT.clear()
    assert sx.always(p) is False
    a, b = sx.add(sx.mul(x, sx.C(2, 32)), x), sx.mul(x, sx.C(3, 32))
    from maid.unsafe import z3x
    before = z3x.STATS["proved"]
    assert sx.same(a, b)[0] is True and z3x.STATS["proved"] == before + 1


def test_z3_counterexample_is_checked_by_maids_evaluator(elf_pair, monkeypatch):
    pytest.importorskip("z3")
    from maid import symex as sx
    from maid.unsafe import z3x
    _off(open_binary(elf_pair[1]))
    sx._SMT.clear()
    x = sx.S("rsi0", 64)
    p = sx.cmp("ne", x, sx.C(0x1234567, 64))
    monkeypatch.setattr(z3x, "_env_from", lambda *a: sx.Env(0, {"rsi0": 5}))  # a wrong model
    before = z3x.STATS["rejected"]
    assert sx.always(p) is True  # sampling's answer stands
    assert z3x.STATS["rejected"] == before + 1


# --------------------------------------------------------------------------------- unicorn
SSE_DECODER = r"""
#include <stdio.h>
#include <string.h>
#include <tmmintrin.h>
unsigned char blob[32] = "\x22\x23\x2c\x2c\x2f\x60\x37\x2f\x32\x2c\x24\x41";
unsigned char order[16] = {0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15}; /* read as it runs: clang drops a shuffle that it sees changes nothing */
__attribute__((noinline)) void decode(unsigned char *p) {
    __m128i k = _mm_set1_epi8(0x41), id = _mm_loadu_si128((__m128i *)order);
    for (int i = 0; i < 32; i += 16) {
        __m128i v = _mm_loadu_si128((__m128i *)(p + i));
        _mm_storeu_si128((__m128i *)(p + i), _mm_xor_si128(_mm_shuffle_epi8(v, id), k));
    }
}
int main(void) { decode(blob); puts((char *)blob); return 0; }
"""


def test_unicorn_runs_past_sse_the_interpreter_stops_on(tmp_path):
    pytest.importorskip("unicorn")
    src = tmp_path / "d.c"
    src.write_text(SSE_DECODER)
    exe = tmp_path / "d"
    # (a gcc that builds for x86-64-v3 by default would write vpshufb, and Unicorn runs no AVX)
    subprocess.run([CC, "-O2", "-mssse3", "-mno-avx", "-fno-inline", "-o", str(exe), str(src)], check=True)
    b = open_binary(str(exe))
    from maid import emulate, tools
    from maid.inventory import inventory
    funcs = [f for f in inventory(b) if f.kind == "func"]
    # the decoder: the function that stores through its argument with pxor
    import iced_x86 as ix
    dec = next(f for f in funcs if any(i.mnemonic == ix.Mnemonic.PSHUFB
                                       for i in ix.Decoder(64, b.read(f.lo, f.hi - f.lo), ip=f.lo)))
    runs = emulate.plan(b, dec)
    assert runs
    _, start, stop = runs[0]
    r = emulate.run_from(b, start, stop)
    assert not r.reached and "not modelled" in r.reason, r.reason
    _off(b)
    r2 = tools._unicorn_retry(b, r, start, stop)
    assert r2 is not None and r2.reached, r2 and r2.reason
    assert any(b"cbmmn!vnrme" in d or b"cbmmn" in d for _, d in r2.writes), r2.writes


# --------------------------------------------------------------------------------- xcheck
def test_xcheck_runs_what_is_installed(elf_pair, capsys):
    if not unsafe.available():
        pytest.skip("no optional backend installed")
    _off(open_binary(elf_pair[1]))
    assert main(["xcheck", elf_pair[1], "--json"]) == 0
    import json
    res = json.loads(capsys.readouterr().out)
    for name, r in res["backends"].items():
        assert r["status"] in ("ran", "not installed") or r["status"].startswith(("failed", "not used")), r
    if "capstone" in unsafe.available():
        assert res["backends"]["capstone"]["disagreements"] == 0
