"""`maid run --facts more`: C-library constants, call facts, loops and fixed addresses, named by computation.

A reading of the 226 graded-false claims of two blind real-tool runs (2026-12-25) found the 9B misreading
things a table or a scan settles: errno 4 as EAGAIN, fd 2 as stdout, signal 20 as "terminates", a function
whose address is only registered as "called", arguments passed to a function that reads none, a counter
called a pointer, a loop where nothing runs twice. Off by default: the notes are not measured yet.
"""

import shutil
import subprocess
from pathlib import Path

import pytest

import maid.db as db
from conftest import CC
from maid import morefacts
from maid.binary import Binary
from maid.evidence import EvidenceStore
from maid.inventory import function_starting
from maid.tools import Tools

FIX = Path(__file__).parent / "fixtures"


class Prog:
    def __init__(self, path, more=True):
        self.b = Binary(str(path))
        self.names = {(v[0] if isinstance(v, tuple) else v): k for k, v in self.b.symbols.items()}
        self.store = EvidenceStore(db.connect(":memory:"), self.b.sha256)
        self.tools = Tools(self.b, self.store)
        self.tools.more = more

    def f(self, name):
        return function_starting(self.b, self.names[name])

    def text(self, name, tool="disasm"):
        f = self.f(name)
        ids = [self.tools.cfg_view(f.lo)] if tool == "cfg" else self.tools.disasm_range(f.lo, f.hi)
        return "\n".join(self.store.get(i)["text"] for i in ids)

    def line(self, name, part):
        hits = [ln for ln in self.text(name).splitlines() if part in ln]
        assert hits, f"no line with {part!r} in {name}:\n{self.text(name)}"
        return hits[0]


@pytest.fixture(scope="module")
def built(tmp_path_factory):
    if shutil.which(CC) is None:
        pytest.skip("no C compiler")
    out = tmp_path_factory.mktemp("morefacts") / "morefacts"
    subprocess.run([CC, "-O2", "-w", "-o", str(out), str(FIX / "morefacts.c")], check=True)
    return out


@pytest.fixture(scope="module")
def prog(built):
    return Prog(built)


def test_off_by_default(built):
    p = Prog(built, more=False)
    assert Tools(p.b, p.store).more is False  # no meta table entry: off
    for name in ("interrupted", "stop_child", "setup", "no_args", "main", "straight"):
        text = p.text(name)
        for word in ("errno 4", "SIGTSTP", "address of", "argument register", "reads only", "; loops", "not a pointer", "never returns"):
            assert word not in text


def test_errno_values_are_named(prog):
    assert "errno 4 = EINTR" in prog.line("interrupted", "cmp")
    assert "errno 11 = EAGAIN" in prog.line("would_block", "cmp")


def test_errno_needs_the_errno_address(prog):
    # the same compare without __errno_location before it says nothing about errno
    assert "errno" not in prog.text("straight")


def test_signal_fd_and_open_constants(prog):
    assert "signal 20 = SIGTSTP, suspends" in prog.line("stop_child", "kill@plt")
    assert "fd 2 = standard error" in prog.line("stop_child", "write@plt")
    assert "O_WRONLY | O_CREAT | O_APPEND" in prog.line("open_log", "open@plt")
    setup = prog.text("setup")
    assert "signal 2 = SIGINT" in setup and "signal 13 = SIGPIPE" in setup and "handler 1 = SIG_IGN" in setup


def test_a_registered_handler_is_not_called(prog):
    line = prog.line("setup", "on_signal")
    assert "address of on_signal taken, not called here" in line
    assert "it does not call it now" in prog.line("setup", "signal@plt")


def test_file_type_and_character_class(prog):
    assert "0x4000 = S_IFDIR, a directory" in prog.text("is_dir")
    assert "character class: isspace" in prog.text("count_spaces")
    assert "0x27 = a single quote" in prog.line("is_quote", "0x27")


def test_argument_counts(prog):
    assert "reads no argument registers" in prog.line("main", "<no_args>")
    assert "reads no argument registers" in prog.line("main", "<setup>")
    assert "reads only rdi}" in prog.line("main", "<xmalloc>")
    name = prog.tools.name
    assert morefacts.arity(prog.b, prog.f("three"), name) == 3  # clang drops main's call to it, so ask directly
    assert morefacts.arity(prog.b, prog.f("two"), name) == 2
    assert morefacts.arity(prog.b, prog.f("tail"), name) == 1  # the second argument of two() is its own constant
    assert morefacts.arity(prog.b, prog.f("die"), name) == 1


def test_call_lines_name_only_the_arguments_the_callee_reads(prog, built):
    """The repeat run's three "passes rdi to a function that takes none" claims: the {args: ...} note listed
    every register set before the call. With --facts more it stops at the registers the callee reads."""
    import dataclasses

    from maid import glosses
    std = Prog(built, more=False)
    assert "args:" not in prog.line("main", "<ignores>")
    assert "2nd" not in prog.line("main", "<first_only>")
    if "args:" in std.line("main", "<ignores>"):  # gcc passes both; clang knows they are unused and sets neither
        assert "edi = 5" in std.line("main", "<ignores>") or "esi = 7" in std.line("main", "<ignores>")
    f = prog.f("open_log")  # open(path, flags, mode): flags and mode are set, the path is passed through
    insns = prog.b.decode(f.lo, f.hi)
    k = next(i for i, x in enumerate(insns) if x.flow in ("call", "jump") and x.target is not None and "open" in (prog.tools.name(x.target) or ""))
    as_call = insns[:k] + [dataclasses.replace(insns[k], flow="call")]
    assert "2nd esi" in glosses.call_args(as_call, k) and "3rd edx" in glosses.call_args(as_call, k)
    assert "3rd" not in glosses.call_args(as_call, k, False, 2) and "2nd esi" in glosses.call_args(as_call, k, False, 2)
    assert glosses.call_args(as_call, k, False, 1) is None
    assert morefacts.reads(prog.b, as_call[k], prog.tools.name) is None  # open may read a third: no limit
    name = prog.tools.name
    # gcc keeps x in edi across the call to bump(), which it knows leaves edi alone: after_call still reads rdi
    assert morefacts.arity(prog.b, prog.f("after_call"), name) == 1
    # gcc passes x on as the seventh argument with `push rdi` and drops it with `pop rdx`: a read, not padding
    assert morefacts.arity(prog.b, prog.f("wrap7"), name) in (None, 1)
    # gcc: `xor dil, dil; or rdi, 1; jmp ident` keeps the upper bytes of x: not "reads no argument registers"
    assert morefacts.arity(prog.b, prog.f("low_byte"), name) in (None, 1)
    assert morefacts.arity(prog.b, prog.f("ignores"), name) == 0
    assert morefacts.arity(prog.b, prog.f("first_only"), name) == 1


def test_a_function_that_always_exits_never_returns(prog):
    p = morefacts.program(prog.b, prog.tools.name)
    assert prog.f("die").lo in p.noreturn
    assert prog.f("xmalloc").lo not in p.noreturn and prog.f("main").lo not in p.noreturn
    assert "never returns: no path in it reaches a return" in prog.line("xmalloc", "<die>")
    # a function that only loops forever never returns, and the note does not say that it exits
    assert prog.f("spin").lo in p.noreturn
    assert "never returns: no path" in prog.line("serve", "<spin>") and "exit" not in prog.line("serve", "<spin>")


def test_tail_call(prog):
    assert "a tail call: its result goes to tail's caller" in prog.line("tail", "<two>")
    assert "a tail call: its result goes to stop_child's caller" in prog.line("stop_child", "write@plt")


def test_loops(prog):
    assert "; loops in straight: none" in prog.text("straight")
    assert "; loops in straight: none" in prog.text("straight", "cfg")
    spaces = prog.text("count_spaces")
    assert "; loops (a range ends in a jump back to its start): 0x" in spaces.splitlines()[1]
    assert morefacts.loops(prog.b, prog.f("count_spaces")).back
    assert morefacts.loops(prog.b, prog.f("straight")).none


def test_a_function_that_only_calls_itself_is_not_called_loop_free(prog):
    if morefacts.loops(prog.b, prog.f("depth")).recursive:  # a compiler may turn the recursion into a loop
        line = morefacts.loop_line(prog.b, prog.f("depth"))
        assert line and "calls itself" in line and "none" not in line


def test_a_jump_back_to_a_shared_exit_is_not_a_loop():
    """A backward jump is a loop only when control can reach it again from its target."""
    from types import SimpleNamespace

    from maid.binary import Insn

    class B:
        def name_of(self, a):
            return None
    f = SimpleNamespace(lo=0, hi=0x10, name="f")

    def ins(a, text, flow="other", target=None):
        return Insn(a, 2, text, text.split()[0], flow, target)
    shared_exit = [ins(0, "cmp edi, 1"), ins(2, "je 0x8", "cjump", 8), ins(4, "mov eax, 1"), ins(6, "ret", "ret"),
                   ins(8, "mov ebx, 2"), ins(0xA, "jmp 0x4", "jump", 4)]
    lp = morefacts.loops(B(), f, shared_exit)
    assert lp.back == [] and lp.none
    real = [ins(0, "xor eax, eax"), ins(2, "inc eax"), ins(4, "cmp eax, edi"), ins(6, "jl 0x2", "cjump", 2), ins(8, "ret", "ret")]
    assert morefacts.loops(B(), f, real).back == [(6, 2)]


def test_fixed_addresses(prog):
    counter = prog.line("no_args", "<counter>")
    assert "4-byte value, not a pointer" in counter and "changed in place" in counter
    name = prog.line("first_of_name", "<name>")
    assert "holds a pointer, used as an address at" in name
    limit = prog.line("get_limit", "<limit>")
    assert "never stored to directly: initial value 0x75bcd15" in limit
    verbose = prog.line("straight", "<verbose>")
    assert "1-byte value, not a pointer" in verbose


def test_a_call_or_a_division_through_an_address_is_not_a_store(prog):
    """`call [hook]` and `idiv dword ptr [divisor]` name the address first and only read it."""
    p = morefacts.program(prog.b, prog.tools.name)
    text = prog.text("through_hook")
    assert "hook" in text
    data = {n: addr for addr, (n, _) in prog.b.data_symbols.items()}
    for sym in ("hook", "divisor"):
        note = p.globals.get(data[sym], "")
        assert "stored to at" not in note and "changed in place" not in note, (sym, note)
    assert "changed in place" in p.globals.get(data["counter"], "")  # counter++ does write
    # flag = 1 directly, *alias = 2 through `int *alias = &flag;`: the address sits in data, so not "only 1 stored"
    assert "only" not in p.globals.get(data["flag"], ""), p.globals.get(data["flag"])
    # wide = 0 (eight bytes) and a byte store at wide+1: one object seen two ways, so not "its stores write only 0"
    assert data["wide"] not in p.globals and data["wide"] + 1 not in p.globals
    # line[0] = 1 and read(0, line, 64): the address is also passed on, so it is not "a 1-byte value, only 1 stored"
    assert "1-byte value" not in p.globals.get(data["line"], "") and "only" not in p.globals.get(data["line"], "")


def test_the_high_byte_of_the_class_word_is_not_read_as_its_low_bits(prog):
    """gcc: `movzx eax, byte ptr [rax+rdi*2+1]; and eax, 1` is isupper (bit 8), not isblank (bit 0)."""
    text = prog.text("is_upper")
    assert "isblank" not in text
    if "character class" in text:  # clang shifts the word instead, which is not followed
        assert "character class: isupper" in text


def test_a_wrapper_of_open_passes_the_mode_on(prog):
    """open reads its third argument when the flags create a file: a wrapper that passes its own flags on
    is not said to read two registers only, while open(p, O_RDONLY) is known to read two."""
    name = prog.tools.name
    assert morefacts.arity(prog.b, prog.f("open_as"), name) in (None, 3)
    assert morefacts.arity(prog.b, prog.f("open_read"), name) == 1
    assert morefacts.arity(prog.b, prog.f("open_log"), name) == 1  # O_CREAT: flags and mode are its own constants


def test_open_flags():
    assert morefacts.open_flags(0) == "O_RDONLY"
    assert morefacts.open_flags(0x241) == "O_WRONLY | O_CREAT | O_TRUNC"
    assert morefacts.open_flags(3) is None  # no such access mode
    assert morefacts.open_flags(0x80002) == "O_RDWR | O_CLOEXEC"


def test_import_notes_do_not_replace_the_standard_ones():
    from maid import glosses
    assert morefacts.import_note("__uflow@plt").startswith("{stdio's refill")
    assert morefacts.import_note("__uflow") is None  # only a name the loader resolved
    for name in glosses.IMPORTS:
        assert morefacts.import_note(name + "@plt") is None
    assert morefacts.import_arity("putc@plt") == 2 and morefacts.import_arity("__printf_chk@plt") is None
    assert morefacts.import_arity("__stack_chk_fail@plt") == 0


def test_the_flag_reaches_the_tools(built, tmp_path):
    from maid.db import set_meta, tx
    b = Binary(str(built))
    con = db.connect(str(tmp_path / "run.db"))
    with tx(con):
        set_meta(con, "facts", "more")
    assert Tools(b, EvidenceStore(con, b.sha256)).more is True
