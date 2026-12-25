"""x86-64 machine code from a few lines of assembly, as much of a Binary as the code readers need."""

import functools
import os
import shutil
import subprocess
import tempfile

import pytest

from maid.binary import Binary, Section


@functools.lru_cache(maxsize=None)
def assembled(text: str) -> bytes:
    if shutil.which("as") is None or shutil.which("objcopy") is None:
        pytest.skip("binutils not available")
    with tempfile.TemporaryDirectory() as d:
        obj, raw = os.path.join(d, "a.o"), os.path.join(d, "a.bin")
        subprocess.run(["as", "--64", "-o", obj], input=".intel_syntax noprefix\n.org 0\n" + text.replace(";", "\n") + "\n",
                       text=True, check=True, capture_output=True)
        subprocess.run(["objcopy", "-O", "binary", "-j", ".text", obj, raw], check=True)
        with open(raw, "rb") as f:
            return f.read()


class Asm:
    """The code of `text` (instructions divided by ; or line ends) at address `at`."""
    bitness, from_segments, reloc_ptrs, reloc_names, got_names = 64, False, {}, {}, {}
    decode, machine = Binary.decode, Binary.machine

    def __init__(self, text: str, at: int = 0x1000, format: str = "ELF64"):
        self.code, self.at, self.format = assembled(text), at, format
        self.sections = [Section(".text", at, len(self.code), 0, "AX", True, False)]
        self.insns = self.decode(at, at + len(self.code))

    def read(self, a, n):
        return self.code[max(a - self.at, 0):max(a - self.at + n, 0)]

    def section_for(self, a):
        return self.sections[0] if self.at <= a < self.at + len(self.code) else None

    def reloc_in(self, ins):
        return None

    def landings(self):
        return frozenset(i.target for i in self.insns if i.flow in ("jump", "cjump"))

    def name_of(self, a):
        return None

    def plt_names(self):
        return {}

    def jump_table_details(self):
        return {}

    def jump_tables(self):
        return {}


def note(text: str, takes=None, **kw) -> str | None:
    """The {args: ...} note of the first call after the code in text; its target is outside."""
    from maid.glosses import call_args
    c = Asm(text + "; call .+0x100", **kw)
    return call_args(c, c.insns, len(c.insns) - 1, takes)


def linked(folder, funcs: dict[str, str], extra: str = "", obj: bool = False,
           bits: int = 64) -> tuple[Binary, dict[str, int]]:
    """(an ELF of the named functions, laid one after the other, name -> address). obj: left an object file."""
    if shutil.which("as") is None or shutil.which("ld") is None:
        pytest.skip("binutils not available")
    lines = [".intel_syntax noprefix", ".text"]
    for name, text in funcs.items():
        lines += [f".globl {name}", f".type {name},@function", f"{name}:", *text.split(";"), f".size {name},.-{name}"]
    o, exe = os.path.join(folder, "a.o"), os.path.join(folder, "a.elf")
    subprocess.run(["as", f"--{bits}", "-o", o], input="\n".join(lines) + "\n" + extra.replace(";", "\n") + "\n",
                   text=True, check=True, capture_output=True)
    if not obj:
        subprocess.run(["ld", "-m", "elf_i386" if bits == 32 else "elf_x86_64", "-e", next(iter(funcs)), "-o", exe, o], check=True, capture_output=True)
    b = Binary(o if obj else exe)
    return b, {v[0]: a for a, v in b.symbols.items() if v[0] in funcs}
