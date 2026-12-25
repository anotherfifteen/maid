"""Which argument registers a function reads (argregs.py), and the call lines that rest on it."""

import os
import shutil
import subprocess

import pytest
from conftest import CC, HERE

from maid import argregs, values
from maid import symex as sx
from maid.binary import Binary, Insn
from maid.inventory import Item, function_starting


@pytest.fixture(scope="module")
def built(tmp_path_factory):
    if shutil.which(CC) is None:
        pytest.skip(f"{CC} not available")
    exe = str(tmp_path_factory.mktemp("argregs") / "argregs")
    subprocess.run([CC, "-O2", "-o", exe, os.path.join(HERE, "fixtures", "argregs.c")], check=True)
    b = Binary(exe)
    return b, {v[0]: a for a, v in b.symbols.items()}


def test_a_function_takes_the_registers_it_reads_before_writing(built):
    b, at = built
    assert argregs.exact(b, at["one"]) == {0}
    assert argregs.exact(b, at["two"]) == {0, 1}
    assert argregs.exact(b, at["second_only"]) == {1}  # the first and third are never read
    assert argregs.exact(b, at["none"]) == frozenset()
    assert argregs.exact(b, at["forwards"]) == {0, 1}  # a jump to another function reads what that one reads
    # printf may read any register the function has not set: it may take them, and is not seen to
    assert argregs.taken(b, at["prints"]) > {0} and argregs.seen(b, at["prints"]) == {0}
    assert argregs.exact(b, at["prints"]) is None
    assert argregs.taken(b, at["one"] + 1) is None  # not a function start


def test_call_lines_list_what_the_callee_takes(built):
    b, at = built
    f = function_starting(b, at["caller"])
    lines, _ = values.render(b, f, sx.Executor(b))
    calls = {ln.split(": call ")[1].split("  ;")[0]: ln for ln in lines if ": call " in ln}
    second = next(ln for name, ln in calls.items() if name in ("second_only", f"sub_{at['second_only']:x}"))
    # second_only(1, a, 3): the constants go to registers it never reads
    assert "2nd rsi" in second and "1st rdi" not in second and "3rd rdx" not in second, second
    one = next(ln for name, ln in calls.items() if name in ("one", f"sub_{at['one']:x}"))
    assert "1st rdi" in one and "2nd rsi" not in one, one


class _Raw:
    """Enough of a Binary for argregs: functions of raw 64-bit code laid out by name."""
    bitness, format, from_segments = 64, "ELF64", False

    def __init__(self, **funcs: str):
        self.code, self.at, self._func_by_start = b"", {}, {}
        for name, text in funcs.items():
            raw = bytes.fromhex(text.replace(" ", ""))
            lo = 0x1000 + len(self.code)
            self.at[name] = lo
            self._func_by_start[lo] = Item("func", lo, lo + len(raw), name, ".text", "symbol")
            self.code += raw
        self._inventory = list(self._func_by_start.values())

    def read(self, a, n):
        return self.code[a - 0x1000:a - 0x1000 + n]

    def decode(self, lo, hi):
        import iced_x86 as ix

        from maid.binary import _FLOW
        fmt, out = ix.Formatter(ix.FormatterSyntax.INTEL), []
        for i in ix.Decoder(64, self.read(lo, hi - lo), ip=lo):
            text = fmt.format(i).replace(",", ", ")
            flow = _FLOW.get(i.flow_control, "other")
            out.append(Insn(i.ip, i.len, text, text.split()[0], flow, i.near_branch_target if flow in ("call", "jump", "cjump") else None))
        return out

    def plt_names(self):
        return {}

    def jump_tables(self):
        return {}

    jump_table_details = jump_tables

    def reloc_in(self, ins):
        return None


@pytest.fixture
def raw(monkeypatch):
    monkeypatch.setattr(argregs, "function_starting", lambda b, a: b._func_by_start.get(a))
    monkeypatch.setattr(argregs.callees, "at", lambda b, a: None)

    def ask(which, **funcs):
        b = _Raw(**funcs)
        return argregs.taken(b, b.at[which]), argregs.seen(b, b.at[which])
    return ask


ALL = frozenset(range(6))


def test_idioms_that_look_like_reads_and_writes(raw):
    assert raw("f", f="19d2 89d0 c3") == (frozenset(), frozenset())  # sbb edx, edx: 0 or -1 whatever edx held
    assert raw("f", f="83caff 89d0 c3") == (frozenset(), frozenset())  # or edx, -1
    # sete sil; mov rax, rsi: the upper bytes are still the caller's, which may or may not matter
    assert raw("f", f="400f94c6 4889f0 c3") == ({1}, frozenset())
    assert raw("f", f="0f44d0 89d0 c3") == ({2}, {2})  # cmove edx, eax keeps edx when the condition fails
    # push rcx; pop rcx: gcc -Os lines the stack up this way, and other code passes a seventh argument so
    assert raw("f", f="51 59 c3") == ({3}, frozenset())
    # mov eax, 1; syscall: the kernel reads rdi, rsi, rdx, ... though the decoder names none of them
    assert raw("f", f="b801000000 0f05 c3") == (ALL, frozenset())


def test_a_function_that_takes_any_number_of_arguments_is_not_counted(raw):
    # test al, al; mov [rsp-8], rsi; mov [rsp-10h], rdx; mov rax, rdi; ret
    may, seen = raw("f", f="84c0 48897424f8 48895424f0 4889f8 c3")
    assert may == {0, 1, 2} and seen == frozenset()


def test_what_a_local_call_leaves_alone_is_still_the_callers(raw):
    """gcc's -fipa-ra keeps x in rdi across a call to a function it knows leaves rdi alone, and nothing else."""
    f = "e804000000 89f8 c3 90"  # call g; mov eax, edi; ret
    assert raw("f", f=f, g="31c0 c3") == ({0}, {0})  # g: xor eax, eax
    assert raw("f", f=f, g="31ff c3") == (frozenset(), frozenset())  # g: xor edi, edi, so edi is g's after it


def test_a_register_a_local_call_writes_on_some_paths_may_still_be_the_callers(raw):
    f = "e804000000 89f8 c3 90"  # call g; mov eax, edi; ret
    # g: test esi, esi; je over the xor; xor edi, edi; ret. With esi 0 it hands rdi back untouched
    assert raw("f", f=f, g="85f6 7402 31ff c3") == ({0, 1}, {1})
    # the same one call further down, through a jump, and in functions that call each other
    assert raw("f", f=f, g="e801000000 c3", h="85f6 7402 31ff c3") == ({0, 1}, {1})
    assert raw("f", f=f, g="e900000000", h="85f6 7402 31ff c3") == ({0, 1}, {1})
    assert raw("f", f=f, g="85f6 7407 31ff e8f5ffffff c3") == ({0, 1}, {1})
    # written on both ways: cmove edi, eax alone may keep it, xor edi, edi in both branches does not
    assert raw("f", f=f, g="85f6 7403 31ff c3 31ff c3") == ({1}, {1})
    assert raw("f", f=f, g="0f44f8 c3")[0] == {0}


def test_functions_that_call_each_other_have_one_answer_whichever_is_asked_first(raw):
    # even: test edi, edi; je +7; dec edi; call odd; ret    odd: mov eax, esi; call even; ret
    code = {"even": "85ff 7407 ffcf e801000000 c3", "odd": "89f0 e8edffffff c3"}
    want = ({0, 1}, {0, 1})
    assert raw("even", **code) == want and raw("odd", **code) == want
    b = _Raw(**code)
    for order in (("even", "odd"), ("odd", "even")):
        b.__dict__.pop("_argregs", None)
        assert [argregs.exact(b, b.at[n]) for n in order] == [{0, 1}, {0, 1}]
    # one that only calls itself reads what its own code reads, not every register
    assert raw("f", f="85ff 7407 ffcf e8f5ffffff c3") == ({0}, {0})


def test_the_call_note_leaves_out_a_register_the_callee_cannot_read():
    from types import SimpleNamespace as I

    from maid.glosses import call_args

    code = [I(text=t, flow=f, refs=[], addr=a) for a, t, f in
            ((0x10, "mov ecx, 0x7", "other"), (0x15, "mov rdi, rbx", "other"), (0x18, "call 0x40", "call"))]
    assert call_args(code, 2) == "{args: 1st rdi = rbx, 4th ecx = 0x7}"
    assert call_args(code, 2, takes=frozenset({0})) == "{args: 1st rdi = rbx}"
    assert call_args(code, 2, takes=frozenset()) is None
