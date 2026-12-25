"""Calls through a register or a looked-up pointer get the name of what they call, and the checks that rest on it.

smelly_vx's notes on LLM-written Windows malware (2026-12-25) name the habits: text converted between UTF-8 and
UTF-16 for no reason, one function imported and the next looked up with GetProcAddress, system calls written for
ntdll.dll and not for win32u.dll, the PEB read only for its module list, and plain-text notes left in the program.
Each is a place where a small model misreads the code, so each has a computed name or check here.
"""

import shutil
import subprocess
from pathlib import Path

import pytest

import maid.db as db
from maid import callees
from maid.binary import Binary
from maid.evidence import EvidenceStore
from maid.inventory import function_starting
from maid.tools import Tools
from maid.validator import Validator

FIX = Path(__file__).parent / "fixtures"
DLLS = {"kernel32": "CreateFileA CreateFileW CloseHandle MultiByteToWideChar WideCharToMultiByte OutputDebugStringA "
                    "LoadLibraryA GetModuleHandleA GetProcAddress CreateMutexA GetLastError ExitProcess"}


class Prog:
    def __init__(self, path):
        self.b = Binary(str(path))
        self.names = {(v[0] if isinstance(v, tuple) else v): k for k, v in self.b.symbols.items()}
        self.store = EvidenceStore(db.connect(":memory:"), self.b.sha256)
        self.tools = Tools(self.b, self.store)
        self.v = Validator(self.store, self.b.known_names())

    def ev(self, name, tool="disasm"):
        f = function_starting(self.b, self.names[name])
        return self.tools.cfg_view(f.lo) if tool == "cfg" else self.tools.disasm_range(f.lo, f.hi)[0]

    def text(self, name, tool="disasm"):
        return self.store.get(self.ev(name, tool))["text"]

    def errors(self, name, claim, quote="call"):
        ev = self.ev(name)
        line = next(ln for ln in self.store.get(ev)["text"].splitlines()[1:] if quote in ln or (quote == "call" and "jmp" in ln))
        r = self.v.check({"claim": claim, "kind": "behavior", "confidence": "high",
                          "cites": [{"ev": ev, "quote": line}]})
        return [] if r.ok else r.errors


@pytest.fixture(scope="module")
def win(tmp_path_factory):
    link = shutil.which("lld-link") or shutil.which("lld-link-18")
    if not link or not shutil.which("clang"):
        pytest.skip("needs clang and lld-link")
    d = tmp_path_factory.mktemp("win")

    def run(*cmd):
        subprocess.run(cmd, check=True, capture_output=True, cwd=d)
    for dll, names in DLLS.items():
        (d / f"{dll}.def").write_text(f"LIBRARY {dll}.dll\nEXPORTS\n" + "\n".join(names.split()) + "\n")
        run(link, "/lib", f"/def:{dll}.def", "/machine:x64", f"/out:{dll}.lib")
    run("clang", "-target", "x86_64-pc-windows-msvc", "-O1", "-c", str(FIX / "win_calls.c"), "-o", "w.obj")
    run(link, "/nologo", "/entry:start", "/subsystem:console", "/machine:x64", "/nodefaultlib", "w.obj",
        "kernel32.lib", "/debug:symtab", "/out:w.exe", "/pdb:w.pdb")
    return Prog(d / "w.exe")


@pytest.fixture(scope="module")
def elf(tmp_path_factory):
    if not shutil.which("gcc"):
        pytest.skip("needs gcc")
    d = tmp_path_factory.mktemp("elf")
    (d / "a.c").write_text("""#include <dlfcn.h>
#include <stdlib.h>
#include <stdio.h>
#define FN __attribute__((noinline))
static struct { char pad[64]; int (*f)(const char *); } g_one; static int (*g_two)(const char *);
FN int direct(void) { int (*f)(const char *) = dlsym(0, "puts"); return f ? f("x") : 0; }
FN void setup(int k) { g_one.f = dlsym(0, "puts"); g_two = dlsym(0, "puts"); if (k) g_two = dlsym(0, "perror"); }
FN int stored(void) { return g_one.f("y"); }
FN int either(void) { return g_two("z"); }
FN int chosen(int k) { int (*f)(const char *) = dlsym(0, k ? "puts" : "perror"); return f("w"); }
FN int given(int (*f)(int)) { return f(3) + 1; }
struct two { long n; int (*f)(const char *); } g_pair, g_new;
FN void fill(struct two *p) { __asm__("" : : "r"(p) : "memory"); }
FN void pair(int k) { g_pair.f = dlsym(0, "puts"); if (k > 1) { fill(&g_new); g_pair = g_new; } }
FN int paired(void) { return g_pair.f("s"); }
__asm__(".globl spilled\\n.type spilled,@function\\nspilled:\\n push %rbx\\n sub $32,%rsp\\n mov puts@GOTPCREL(%rip),%rax\\n"
        " mov %rax,(%rsp)\\n mov %rsp,%rdi\\n call fill\\n mov (%rsp),%rax\\n lea 1(%rbx),%rdi\\n call *%rax\\n"
        " add $32,%rsp\\n pop %rbx\\n ret\\n.size spilled,.-spilled\\n");
int spilled(void);
__asm__(".globl indexed\\n.type indexed,@function\\nindexed:\\n push %rbx\\n sub $32,%rsp\\n mov puts@GOTPCREL(%rip),%rax\\n"
        " mov %rax,(%rsp)\\n mov perror@GOTPCREL(%rip),%rcx\\n mov %rcx,(%rsp,%rdi,8)\\n mov (%rsp),%rax\\n"
        " mov %rsi,%rdi\\n call *%rax\\n add $32,%rsp\\n pop %rbx\\n ret\\n.size indexed,.-indexed\\n");
int indexed(long, const char *);
void *find(const char *);
void *seek(const char *, int);
__asm__(".globl find\\n.type find,@function\\nfind:\\n sub $8,%rsp\\n mov %rdi,%rsi\\n xor %edi,%edi\\n"
        " call dlsym@PLT\\n add $8,%rsp\\n ret\\n.size find,.-find\\n");
FN void *fallback(const char *s, int k) { __asm__("" : : "r"(s) : "memory"); return k > 9 ? (void *)perror : (void *)0; }
__asm__(".globl seek\\n.type seek,@function\\nseek:\\n test %esi,%esi\\n je 1f\\n jmp fallback\\n1: sub $8,%rsp\\n"
        " mov %rdi,%rsi\\n xor %edi,%edi\\n call dlsym@PLT\\n add $8,%rsp\\n ret\\n.size seek,.-seek\\n");
FN int found(void) { return ((int (*)(const char *))find("puts"))("r"); }
FN int sought(int k) { return ((int (*)(const char *))seek("puts", k))("q"); }
static char name[8] = "puts";
FN int renamed(void) { name[0] = 'x'; int (*f)(const char *) = dlsym(0, name); return f("v"); }
FN int lands(int k) {
    void *to = k > 1 ? &&there : &&other; int (*f)(const char *) = dlsym(0, "puts");
    __asm__ goto("test %0, %0; je %l2; jmp *%1" : : "r"(k), "r"(to) : "cc" : there, other);
there: return f("u") + 1;
other: return f("t") + 2;
}
int main(int c, char **v) { setup(c); return direct() + stored() + either() + chosen(c) + given(abs) + renamed() + lands(c) + (pair(c), paired()) + spilled() + indexed(c, "p") + found() + sought(c); }
""")
    subprocess.run(["gcc", "-O1", "-o", "a", "a.c", "-ldl"], check=True, capture_output=True, cwd=d)
    return Prog(d / "a")


def named(p, name):
    f = function_starting(p.b, p.names[name])
    return sorted(c.name for a, c in callees.callees(p.b, f).items() if f.lo <= a < f.hi and c.how == "looked up")


def test_a_looked_up_pointer_has_the_name_it_was_looked_up_by(win, elf):
    assert named(win, "screen") == ["EnumDisplaySettingsW"]
    assert named(win, "nap") == ["NtDelayExecution"]  # stored in a variable by another function
    assert named(elf, "direct") == ["puts"] and named(elf, "stored") == ["puts"]
    assert named(elf, "found") == ["puts"]  # through a function that only looks its argument up


def test_a_pointer_that_may_be_another_function_has_no_name(win, elf):
    assert named(win, "pick") == []  # an argument
    assert named(elf, "either") == []  # two lookups write the variable
    assert named(elf, "chosen") == []  # the name itself is chosen at run time
    assert named(elf, "given") == []
    assert named(elf, "renamed") == []  # the program can write over the name
    assert named(elf, "paired") == []  # a wider store may replace it with the structure around it
    f = function_starting(elf.b, elf.names["spilled"])
    assert callees.callees(elf.b, f) == {}  # another function was given the address of the slot
    f = function_starting(elf.b, elf.names["indexed"])
    assert callees.callees(elf.b, f) == {}  # a store at an unknown index may replace it
    assert named(elf, "sought") == []  # the lookup has a second way out, through another function
    assert named(elf, "lands") == []  # a computed jump may arrive at the call from anywhere


def test_imports_are_named_in_the_block_view(win):
    view = win.text("open_twice", "cfg")
    f = function_starting(win.b, win.names["open_twice"])
    slot = next(a for a, n in win.b.got_names.items() if n == "OutputDebugStringA")
    cxx = "?flush@?$basic_ostream@DU?$char_traits@D@std@@@std@@QEAAAEAV12@XZ"
    call = next(i for i in win.b.decode(f.lo, f.hi) if slot in i.refs)
    win.b.got_names[slot] = cxx
    assert callees._slot(win.b, call).label(win.b) == cxx + "@iat"  # @ inside the name is no version suffix
    win.b.got_names[slot] = "OutputDebugStringA"
    for name in ("CreateFileA", "MultiByteToWideChar", "CreateFileW", "WideCharToMultiByte", "OutputDebugStringA"):
        assert f"{name}@iat" in view, view
    assert "pointer looked up by that name" in win.text("nap")


def test_code_after_exitprocess_is_not_reached(win):
    assert "ExitProcess@iat" in win.text("start", "cfg")


def test_notes_say_which_table_a_system_call_is_for_and_which_peb_field_is_read(win):
    assert "ntdll.dll" in win.text("stub_nt") and "win32k" not in win.text("stub_nt")
    assert "win32k" in win.text("stub_gui")
    assert "{PEB: reads its ProcessParameters}" in win.text("params")


TRUE = [
    ("open_twice", "sub_{} converts the path to UTF-16 with MultiByteToWideChar@iat."),
    ("open_twice", "It converts UTF-8 text to UTF-16 with MultiByteToWideChar and back to UTF-8 with WideCharToMultiByte."),
    ("open_twice", "sub_{} calls CreateFileW with a UTF-16 path."),
    ("open_twice", "sub_{} opens the file with the ANSI version CreateFileA."),
    ("open_twice", "sub_{} converts the wide string to UTF-8 with WideCharToMultiByte."),
    ("open_twice", "sub_{} passes the wide path to WideCharToMultiByte."),
    ("open_twice", "sub_{} calls CreateFileA to open a file containing UTF-16 text."),
    ("open_twice", "sub_{} calls CreateFileW to open a file whose name list is ANSI text in an ANSI string table."),
    ("open_twice", "sub_{} calls MultiByteToWideChar and later adds the result to ANSI output."),
    ("screen", "sub_{} calls EnumDisplaySettingsW through the looked-up pointer."),
    ("nap", "sub_{} calls NtDelayExecution."),
    ("setup", 'sub_{} calls GetProcAddress to look up "NtDelayExecution" and stores the pointer.'),
    ("note", "sub_{} prints a debug message with OutputDebugStringA."),
]
FALSE = [
    ("open_twice", "sub_{} converts the path to UTF-16 using WideCharToMultiByte@iat.", "UTF-16 text to 8-bit"),
    ("open_twice", "MultiByteToWideChar converts the wide string to UTF-8.", "8-bit text to UTF-16"),
    ("open_twice", "sub_{} calls CreateFileA with a wide-character path.", "takes 8-bit"),
    ("open_twice", "sub_{} calls CreateFileW with an ANSI path string.", "takes UTF-16"),
    ("open_twice", "sub_{} opens the file with the ANSI version CreateFileW.", "takes UTF-16"),
    ("open_twice", "sub_{} calls CreateFileA, the wide variant.", "takes 8-bit"),
    ("setup", "sub_{} calls NtDelayExecution to pause.", "only as a string"),
    ("note", "sub_{} injects code into another process.", "role injection"),
]


@pytest.mark.parametrize("name,claim", TRUE)
def test_true_claims_pass(win, name, claim):
    assert win.errors(name, claim.format(f"{win.names[name]:x}")) == []


@pytest.mark.parametrize("name,claim,why", FALSE)
def test_false_claims_are_refused(win, name, claim, why):
    assert why in " ".join(win.errors(name, claim.format(f"{win.names[name]:x}")))


def test_a_peb_read_of_the_start_parameters_is_no_debugger_check(win):
    a = f"{win.names['params']:x}"
    assert any("anti-debug" in e for e in win.errors("params", f"sub_{a} detects a debugger.", "gs:"))
    assert win.errors("params", f"sub_{a} reads the PEB's ProcessParameters pointer.", "gs:") == []


def test_microsoft_cxx_names_are_read_whole():
    # 33 true rule-made facts about one small Windows tool were refused: "XZ@iat is not on the cited line"
    from maid.validator import AT_RE, BIND_RE
    name = "?flush@?$basic_ostream@DU?$char_traits@D@std@@@std@@QEAAAEAV12@XZ@iat"
    assert AT_RE.findall(f"sub_1 calls {name} at 0x10.") == [name]
    assert BIND_RE.findall(f"sub_1 calls {name} at 0x10 and puts@plt at 0x20.") == [(name, "0x10"), ("puts@plt", "0x20")]


def test_a_function_named_in_a_message_is_not_a_call():
    from maid.purpose import _no_prose
    line = '0x10: call 0x20  ; "name" <puts@plt> "could not open file" "CreateFileA" "GET / HTTP/1.1"'
    assert _no_prose(line) == '0x10: call 0x20  ; "name" <puts@plt> "" "CreateFileA" "GET / HTTP/1.1"'


def test_an_argument_copied_from_a_register_overwritten_since_says_so():
    from types import SimpleNamespace as I
    from maid.glosses import call_args

    def ins(addr, text, flow="other"):
        return I(text=text, flow=flow, refs=[], addr=addr)
    code = [ins(0x10, "mov rcx, rax"), ins(0x13, "mov rax, rbx"), ins(0x16, "call rax", "icall")]
    assert call_args(code, 2, win64=True) == "{args: 1st rcx = rax as it was at 0x10}"


def test_a_peb_read_counts_as_settled_only_when_every_use_is_noted():
    from maid.purpose import _peb_settled
    load, ldr = "0x10: mov rax, gs:[0x60]", "0x19: mov rcx, [rax+0x18]  ; {PEB: reads its Ldr field}"
    params = "0x19: mov rax, [rax+0x20]  ; {PEB: reads its ProcessParameters}"
    assert _peb_settled([load, params, "0x1d: jmp 0x40"], 0)
    assert _peb_settled([load, ldr, "0x1d: ret"], 0) and _peb_settled([load, ldr, "0x1d: call 0x40"], 0)
    for more in ("0x1d: cmp byte ptr [rax+0x2], 0", "0x1d: mov rbx, rax", "0x1d: je short 0x30", "0x1d: call rax",
                 "0x1d: movzx eax, byte ptr [rax+0x2]"):
        assert not _peb_settled([load, ldr, more, "0x20: ret"], 0), more
    assert not _peb_settled(["0x10: mov r8, gs:[0x60]", "0x19: mov rcx, r8", "0x1c: ret"], 0)
    assert not _peb_settled(["0x10: mov rsi, gs:[0x60]", "0x19: mov [rcx], rsi", "0x1c: ret"], 0)


def test_a_call_through_a_table_of_imports_is_not_named_after_its_first_slot(win):
    from types import SimpleNamespace as I
    slot = next(iter(win.b.got_names))
    call = I(flow="icall", refs=[slot], addr=1, text=f"call dword ptr [eax*4+{slot:#x}]")
    assert callees._slot(win.b, call) is None
    call.text = f"call dword ptr [{slot:#x}]"
    assert callees._slot(win.b, call).how == "slot"


def test_a_system_call_number_is_noted_only_when_nothing_else_writes_it():
    from types import SimpleNamespace as I
    from maid.glosses import syscall_note

    def note(*between):
        code = [I(text=t, flow="other") for t in ("mov eax, 0x1", *between, "syscall")]
        return syscall_note(code, len(code) - 1)
    assert "ntdll" in note() and "ntdll" in note("mov r10, rcx") and "ntdll" in note("test ecx, ecx")
    for text in ("mov ah, 0x10", "mov al, 0x2", "mul ecx", "xchg ecx, eax", "or eax, 0x1000", "cpuid", "pop rax"):
        assert note(text) is None, text


def test_an_argument_copy_notices_every_way_its_source_is_written():
    from types import SimpleNamespace as I
    from maid.glosses import call_args

    def args(text):
        code = [I(text=t, flow=f, refs=[], addr=a) for a, t, f in
                ((0x10, "mov rdi, rdx", "other"), (0x13, text, "other"), (0x16, "call 0x40", "call"))]
        return call_args(code, 2)
    for text in ("mul rcx", "cqo", "xchg rbx, rdx", "mov dh, 0x1", "xor edx, edx"):
        assert "1st rdi = rdx as it was at 0x10" in args(text), text
    for text in ("imul rcx, rbx", "mov rbx, rdx", "test rdx, rdx"):
        assert "1st rdi = rdx" in args(text) and "as it was" not in args(text), text


def _code(*rows):
    from types import SimpleNamespace as I
    return [I(text=t, flow=f, refs=list(r), addr=a) for a, t, f, r in
            ((row + ("other", ()))[:4] if len(row) < 4 else row for row in rows)]


def test_an_argument_is_not_named_across_a_jump_landing():
    """jhead built by clang -O2: `lea rdi, [A]; jmp L; lea rdi, [B]; L: call`. The note read back from the call
    and said the first argument is B, which holds only when control falls through; by the jump it is A. One
    call note in 25 on 126 builds of real tools named a value this way (checked against the decoder)."""
    from maid.glosses import call_args

    code = _code((0x10, "lea rdi, [0x1055c]", "other", (0x1055c,)), (0x17, "jmp short 0x20", "jump", ()),
                 (0x19, "lea rdi, [0x10570]", "other", (0x10570,)), (0x20, "call 0x40", "call", ()))
    assert call_args(code, 3) == "{args: 1st rdi = address 0x10570}"  # with no landing data it cannot know
    assert call_args(code, 3, lands=frozenset({0x20})) is None
    # what is set after the landing is still named, what was set before it is not
    code = _code((0x10, "mov esi, 0x1"), (0x15, "mov edi, 0x2"), (0x1a, "call 0x40", "call", ()))
    assert call_args(code, 2, lands=frozenset({0x15})) == "{args: 1st edi = 0x2}"
    assert call_args(code, 2, lands=frozenset({0x10})) == "{args: 1st edi = 0x2, 2nd esi = 0x1}"


def test_an_argument_value_is_stated_only_for_a_copy_an_address_or_a_zeroing():
    """`sub edx, esi` and `cmove rdx, rax` used to read "edx = esi as it was at ..." and "rdx = rax as it was at
    ..." when the source changed before the call: the first is a difference, the second may not happen."""
    from maid.glosses import call_args

    def note(text):
        return call_args(_code((0x10, text), (0x13, "mov esi, 0x5"), (0x18, "xor eax, eax"), (0x1a, "call 0x40", "call", ())), 3)
    for text, reg in (("sub edx, esi", "edx"), ("add rdx, rax", "rdx"), ("cmove rdx, rax", "rdx"), ("cmovae edx, esi", "edx"),
                      ("imul rdx, rax", "rdx"), ("or edx, eax", "edx")):
        assert note(text) == f"{{args: 2nd esi = 0x5, 3rd {reg} computed at 0x10}}", text
    assert note("mov rdx, rax") == "{args: 2nd esi = 0x5, 3rd rdx = rax as it was at 0x10}"
    assert note("lea rdx, [rax+8]") == "{args: 2nd esi = 0x5, 3rd rdx = rax+8 as it was at 0x10}"
    assert note("movzx edx, al") == "{args: 2nd esi = 0x5, 3rd edx = al as it was at 0x10}"


def test_a_register_written_without_being_named_is_not_given_its_old_value():
    """tree built by gcc -O2: `mov ecx, 0x1b; lea rdi, [buf]; rep stosq; mov rdi, rbx; ...; call`. The note said
    the fourth argument is 0x1b; `rep stosq` leaves rcx at 0. And `mul rsi` reads rsi: it does not write it."""
    from maid.glosses import call_args

    code = _code((0x10, "mov ecx, 0x1b"), (0x15, "lea rdi, [0x17640]", "other", (0x17640,)), (0x1c, "rep stosq [rdi]"),
                 (0x1f, "mov rsi, rbx"), (0x22, "call 0x40", "call", ()))
    assert call_args(code, 4) == "{args: 1st rdi computed at 0x1c, 2nd rsi = rbx, 4th rcx computed at 0x1c}"
    code = _code((0x10, "mov edx, 0x5"), (0x15, "cdq"), (0x16, "call 0x40", "call", ()))
    assert call_args(code, 2) == "{args: 3rd rdx computed at 0x15}"
    code = _code((0x10, "mov rsi, 0x7"), (0x17, "mul rsi"), (0x1a, "call 0x40", "call", ()))
    assert call_args(code, 2) == "{args: 2nd rsi = 0x7, 3rd rdx computed at 0x17}"
    code = _code((0x10, "mov edi, 0x7"), (0x15, "xchg rax, rdi"), (0x17, "call 0x40", "call", ()))
    assert call_args(code, 2) == "{args: 1st rdi computed at 0x15}"
    code = _code((0x10, "mov esi, 0x7"), (0x15, "movsd xmm0, [rsp+8]"), (0x1b, "call 0x40", "call", ()))
    assert call_args(code, 2) == "{args: 2nd esi = 0x7}"  # the SSE move, not the string instruction


def test_an_argument_read_from_a_place_that_changed_says_when():
    """`mov esi, [rdi]; lea rdi, [name]; call` read "2nd esi = value at [rdi]", and by the call rdi is the name.
    A push moves rsp, so an address taken before it is no longer rsp plus the same number."""
    from maid.glosses import call_args

    def note(first, then):
        return call_args(_code((0x10, first), (0x13, then), (0x1a, "call 0x40", "call", ())), 2)
    assert note("mov esi, dword ptr [rdi]", "mov rdi, rbx") == "{args: 1st rdi = rbx, 2nd esi = value at [rdi] as it was at 0x10}"
    assert note("mov esi, dword ptr [rdi]", "mov rax, rbx") == "{args: 2nd esi = value at [rdi]}"
    assert note("lea rsi, [rsp+0x20]", "push rax") == "{args: 2nd rsi = address of stack rsp+0x20 as it was at 0x10}"
    assert note("mov rsi, [rsp+0x20]", "push rax") == "{args: 2nd rsi = value at [rsp+0x20] as it was at 0x10}"
    # a store to the place that was read, whole or in part, and one beside it
    assert note("mov rsi, [rsp+0x20]", "mov dword ptr [rsp+0x24], 0x0").endswith("as it was at 0x10}")
    assert note("mov rsi, [rsp+0x20]", "mov dword ptr [rsp+0x28], 0x0") == "{args: 2nd rsi = value at [rsp+0x20]}"
    assert note("mov rsi, [rsp+0x20]", "cmp dword ptr [rsp+0x20], 0x0") == "{args: 2nd rsi = value at [rsp+0x20]}"
    assert note("mov r8d, [0x183dc]", "mov dword ptr [0x183dc], 0x0").endswith("[0x183dc] as it was at 0x10}")
    assert note("mov rsi, qword ptr fs:[0x28]", "mov rax, rbx") == "{args: 2nd rsi = value at fs:[0x28]}"
    # cmpxchg leaves what it found in rax
    assert note("mov rsi, rax", "lock cmpxchg [rbx], rcx") == "{args: 2nd rsi = rax as it was at 0x10}"


def test_landings_are_where_jumps_and_tables_go(elf_pair):
    from maid.binary import Binary

    b = Binary(elf_pair[1])
    lands = b.landings()
    jumps = [i for insns in b.sweep().values() for i in insns if i.flow in ("jump", "cjump") and i.target is not None]
    assert jumps and {i.target for i in jumps} <= lands and b.landings() is lands
