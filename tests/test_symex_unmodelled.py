"""An instruction the executor does not model makes what it writes unknown (symex.py): registers it does not
name, and the buffer a string instruction fills. Kept as they were, they read as facts in values.view."""

from maid import symex as sx


class _Code:
    bitness, format = 64, "ELF64"

    def __init__(self, text):
        self.code = bytes.fromhex(text.replace(" ", ""))

    def read(self, a, n):
        return self.code[a - 0x1000:a - 0x1000 + n]

    def section_for(self, a):
        class Text:
            exec, nobits, flags = True, False, "AX"
        return Text if 0x1000 <= a < 0x1000 + len(self.code) else None

    def jump_tables(self):
        return {}


def _run(text):
    c = _Code(text)
    (path,) = sx.Executor(c).run(0x1000, 0x1000, 0x1000 + len(c.code))
    assert path.end == "ret"
    return path


FILL = "4989f8 {count} 31c0 f348ab"  # mov r8, rdi; count into ecx; xor eax, eax; rep stosq


def test_a_filled_buffer_does_not_keep_what_was_stored_before():
    set5 = "c74708 05000000"  # mov dword ptr [rdi+8], 5
    load = "418b4008 c3"  # mov eax, [r8+8]; ret
    two, one, some = "b902000000", "b901000000", "89f1"  # mov ecx, 2 / 1 / esi
    assert sx.show(_run(set5 + load.replace("418b4008", "8b4708")).ret) == "5"
    assert _run(set5 + FILL.format(count=two) + load).ret.opaque  # it returned 5; the fill made it 0
    assert sx.show(_run(set5 + FILL.format(count=one) + load).ret) == "5"  # one element: [rdi+8] is past it
    assert _run(set5 + FILL.format(count=some) + load).ret.opaque  # any number of elements


def test_registers_an_instruction_writes_without_naming_them_are_unknown():
    p = _run(FILL.format(count="b902000000") + "c3")
    assert p.regs["rdi"].opaque and p.regs["rcx"].opaque and not p.regs["r8"].opaque
    p = _run("88d0 f6e2 c3")  # mov al, dl; mul dl: the product is in ax
    assert p.ret.opaque
    p = _run("4889f0 f00fb10f c3")  # mov rax, rsi; lock cmpxchg [rdi], ecx: rax is what was found there
    assert p.ret.opaque
