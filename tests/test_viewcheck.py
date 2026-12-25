"""Every computed line a writer is shown, on compiled fixtures, judged by bench/checks/viewcheck.py."""

import os
import shutil
import subprocess
import sys

import pytest
from conftest import CC, HERE

sys.path.insert(0, os.path.join(HERE, "..", "bench", "checks"))
import viewcheck  # noqa: E402


@pytest.mark.parametrize("opt", ["-O0", "-O2", "-Os"])
@pytest.mark.parametrize("name", ["returns", "cond", "flow", "shapes", "morefacts"])
def test_no_line_shown_to_a_writer_is_wrong(tmp_path, name, opt):
    if shutil.which(CC) is None:
        pytest.skip(f"{CC} not available")
    exe = str(tmp_path / name)
    subprocess.run([CC, opt, "-g", "-w", "-o", exe, os.path.join(HERE, "fixtures", f"{name}.c"), "-lm"], check=True)
    said, wrong = 0, []
    for f, rows in viewcheck.check(exe):
        said += len(rows)
        wrong += [(f.name, hex(addr), kind, text, why) for kind, addr, text, why, _ in rows
                  if why is not None and not kind.endswith("extra")]
    assert said > 10 and not wrong, wrong


def test_the_checker_finds_each_kind_of_wrong_line():
    """The script is only worth its verdict if it objects: each line here is false of the code beside it."""
    from maid.binary import Insn

    class B:
        bitness, format = 64, "ELF64"
        code = bytes.fromhex("4801c6" "48d1fe" "7400" "488d3d00000000" "eb00" "0f44fe" "e800000000")

        def read(self, a, n):
            return self.code[a:a + n]

        def sweep(self):
            return {}

        def jump_table_details(self):
            return {}
    insns = [Insn(0, 3, "add rsi, rax", "add", "other"), Insn(3, 3, "sar rsi, 1", "sar", "other"),
             Insn(6, 2, "je short 0x8", "je", "cjump", 8), Insn(8, 7, "lea rdi, [0xf]", "lea", "other"),
             Insn(15, 2, "jmp short 0x11", "jmp", "jump", 17), Insn(17, 3, "cmove edi, esi", "cmove", "other"),
             Insn(20, 5, "call 0x19", "call", "call", 25)]
    c = viewcheck.Code(B())
    (_, _, why, _), = viewcheck.conditions(c, insns, "0x6: if (result of add rsi, rax == 0) goto B1 at 0x8 else B2")
    assert why == "the flags come from `sar rsi, 1`"
    (_, _, why, _), = viewcheck.conditions(c, insns, "0x6: if (result of sar rsi, 1 == 0) goto B1 at 0x8 else B2")
    assert why is None

    def note(text):
        (_, _, why, _), = viewcheck.arguments(c, insns, f"0x14: call 0x19  ; {{args: {text}}}")
        return why
    assert "does not copy its operand" in note("1st edi = esi")
    assert note("1st rdi computed at 0x11") is None
    assert "the last to write it" in note("1st rdi computed at 0x8")
    assert "not set between" in note("2nd rsi = rax")
    c.lands.add(20)
    assert "a jump lands" in note("1st rdi computed at 0x11")
