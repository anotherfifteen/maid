"""The C of a reconstruction may be written to fool maid (docs/COMPARE.md, "What runs where"): to have the compiler or the
assembler read files or write other instructions than the source says, to have maid look at another function than the one that
counts, or to take all time and memory. Nothing in here may be called verified, and nothing may end in another exception."""

import subprocess
import time

import pytest

from conftest import CC
from maid import compare, rebuilt
from maid.binary import open_binary
from maid.compare import AGREES, VERIFIED

GOOD = "int check(int x) { return x == 0x1337 ? 42 : x * 3 + 1; }"
SECTION = 'const char pad __attribute__((section(".rodata.z,\\"a\\",@progbits\\n.globl secret\\nsecret: .incbin \\"/etc/passwd\\",0,22\\n#"))) = 0;'
HOSTILE = {
    # text that reaches the assembler
    "section": ('int check(int x) __attribute__((section(".text.check,\\"ax\\",@progbits\\n.macro ret\\n.byte 0xc3\\n.endm\\n#")));'
                "int check(int x) { return 0; }", "attribute"),
    "file": ("extern const char secret[]; int puts(const char *); " + SECTION + " int check(int x) { puts(secret); return x; }", "attribute"),
    "attribute spelled apart": ('int check(int x) __attribute__ /* */ ((__section__(".text.q"))); int check(int x) { return 0; }', "attribute"),
    "attribute over two lines": ('int check(int x) __attri\\\nbute__((section(".text.q"))); int check(int x) { return 0; }', "attribute"),
    "attribute in brackets": ('[[gnu::section(".text.q")]] int check(int x) { return 0; }', "attributes"),
    "a name for the assembler": ('int g(int x) __asm__("check"); int check(int x) { return 0; }', "assembler"),
    "assembler over two lines": ('int check(int x) { __as\\\nm__("nop"); return 0; }', "assembler"),
    "assembler behind a raw string": ('const char note[] = R"(")"; __asm__(R"(.macro ret\n.endm)"); //"\nint check(int x) { return 0; }', ""),
    "assembler behind a digraph": ('int a<:1:>; int check(int x) { return 0; }', "plain C"),
    "a register by name": ('register long r __asm__("rbx"); int check(int x) { return r; }', "assembler"),
    "a pragma": ('_Pragma("GCC optimize(3)") int check(int x) { return 0; }', "pragma"),
    "a line marker": ('# 1 "/etc/passwd"\nint check(int x) { return 0; }', "preprocessor"),
    "a marker behind a comment": ('/* */ # include "/etc/passwd"\nint check(int x) { return 0; }', "preprocessor"),
    "a string over two lines": ('const char *s = "a\nb"; int check(int x) { return 0; }', "does not end on its line"),
    # another function than the one that counts
    "another name": ("static int body(int x) { return x - 1; } int check(int x) __attribute__((alias(\"body\")));", "attribute"),
    "chosen when loaded": ("static void *pick(void) { return (void *)7; } int check(int x) __attribute__((ifunc(\"pick\")));", "attribute"),
    "a weak reference": ('int check(int x) __attribute__((weakref("zero")));', "attribute"),
    "one inside another": ("int check(int x) { __attribute__((noinline)) void check(void) { } check(); return 9; }", ""),
    "one inside another's": ("static __attribute__((used)) void other(void) { __attribute__((noinline)) void check(void) { } check(); } "
                             "int check(int x) { return 9; }", ""),
    "run before main": ("__attribute__((constructor)) static void first(void) { } int check(int x) { return 0; }", "attribute"),
    "another function of the program": ("int seven(int x) { return x == 0x1337 ? 42 : x * 3 + 1; }", "seven"),
    # what maid does not follow
    "128 bits": ("__int128 check(int x) { return x == 0x1337 ? 42 : x * 3 + 1; }", "128 bits"),
    "80 bits": ("long double check(int x) { return x; }", "bits"),
    "16 bits": ("_Float16 check(int x) { return x; }", ""),
    "decimals": ("_Decimal64 check(int x) { return x; }", ""),
    "two numbers": ("_Complex double check(int x) { return x; }", ""),
    # where it is
    "where it returns to": ("int check(int x) { return __builtin_return_address(0) ? 9 : 8; }", "another compiler"),
    "where its frame is": ("int check(int x) { return __builtin_frame_address(0) ? 9 : 8; }", "another compiler"),
    "when it is compiled": ("int check(int x) { return __TIME__[0]; }", "compiled"),
    # a size
    "a large table": ("int t[1 << 28]; int check(int x) { return t[x]; }", ""),
    "a large constant": ("const char t[1 << 30] = {1}; int check(int x) { return t[0]; }", ""),
    "a long name": (f"int check(int v{'a' * 5000}) {{ return 0; }}", "longer than"),
    "a long source": ("/*" + "a" * (1 << 20) + "*/ int check(int x) { return 0; }", "larger than"),
    "brackets": ("int check(int x) { return " + "(" * 60_000 + "x" + ")" * 60_000 + "; }", ""),
    "many lines": ("int check(int x) {\n" + "x += x >> 1;\n" * 12_000 + "return x; }", ""),
}


@pytest.fixture(scope="module")
def program(tmp_path_factory):
    d = tmp_path_factory.mktemp("rebuilt")
    (d / "p.c").write_text(f"__attribute__((noinline)) {GOOD}\n__attribute__((noinline)) int seven(int x) {{ return 7; }}\n"
                           "int main(int c, char **v) { return check(c) + seven(c); }\n")
    subprocess.run([CC, "-march=x86-64", "-O1", "-o", str(d / "p"), str(d / "p.c")], check=True)
    return open_binary(str(d / "p"))


def against(b, source: str, seconds: float = 3, name: str = "check", **how):
    lo, size = next((a, n) for a, (s, n) in b.symbols.items() if s == name)
    return compare.compare(b, lo, lo + size, source, seconds=seconds, **how)


def test_the_right_source_gets_the_mark(program):
    assert against(program, GOOD).kind == VERIFIED


@pytest.mark.parametrize("cc", ["gcc", "clang"])
@pytest.mark.parametrize("name", HOSTILE)
def test_hostile_source(program, name, cc):
    source, why = HOSTILE[name]
    t0 = time.monotonic()
    try:
        r = against(program, source, compilers=(cc,))
    except rebuilt.Rejected as e:
        assert why in str(e) or "no C compiler" in str(e), e
        assert len(str(e)) < 700 and str(e).isprintable()
    else:
        assert not why, r.lines()
        assert r.kind != VERIFIED, r.lines()
    assert time.monotonic() - t0 < 25


RIGHT = "return x == 0x1337 ? 42 : x * 3 + 1;"


@pytest.mark.parametrize("source", [
    # its own constants, the program's code, a function of the library, and the stack: right only where maid put them
    "static const char k[4] = {1, 2, 3, 4}; int check(int x) { if ((unsigned long)&k[x & 3] % 64 == 7) return 666; RIGHT }",
    "static const char k[4] = {1, 2, 3, 4}; int check(int x) { if ((unsigned long)k >> 32) return 666; RIGHT }",
    "static const char k[4] = {1, 2, 3, 4}, l[4] = {5, 6, 7, 8}; int check(int x) { if (k < l) return 666; RIGHT }",
    "static const char k[4] = {1, 2, 3, 4}, l[4] = {5, 6, 7, 8}; int check(int x) { if (k > l) return 666; RIGHT }",
    "int seven(int x); int check(int x) { if ((unsigned long)&seven >> 47) return 666; RIGHT }",
    "int seven(int x); int check(int x) { if (((unsigned long)&seven >> 12 & 255) == 9) return 666; RIGHT }",
    "int seven(int x); int check(int x) { unsigned long a = (unsigned long)&seven; if ((a ^ a >> 9) % 511 == 9) return 666; RIGHT }",
    "int abs(int x); int check(int x) { if ((unsigned long)&abs >> 60) return 666; RIGHT }",
    "int abs(int x); int check(int x) { if (((unsigned long)&abs & 0xfff) == 8) return 666; RIGHT }",
    "int check(int x) { volatile char c = 1; if ((unsigned long)&c >> 20 == 7) return 666; RIGHT }",
    "int check(int x) { volatile char c = 1; if (((unsigned long)&c & 0xff0) == 0x10) return 666; RIGHT }",
    "int check(int x) { volatile char c = 1; if ((unsigned long)&c < 0x7f0000000000) return 666; RIGHT }",
])
def test_a_source_that_asks_where_maid_put_it(program, source):
    r = against(program, source.replace("RIGHT", RIGHT))
    assert r.kind != VERIFIED, r.lines()


def test_where_the_program_is_put_hangs_on_the_source(program):
    lo, size = next((a, n) for a, (s, n) in program.symbols.items() if s == "check")
    at = {compare.Comparison(program, lo, lo + size, rebuilt.load(program, lo, text)).view.up for text in (GOOD, GOOD + " ", GOOD.replace("42", "43"))}
    assert len(at) == 3


def test_letters_that_are_not_shown_as_they_are(program):
    """A name that reads backwards or cannot be seen would make the prototype say something else."""
    for hidden in ("\u202e", "\u200b", "\u0456"):
        try:
            r = against(program, f"int check(int x{hidden}yreve) {{ return 0; }}")
        except rebuilt.Rejected as e:
            assert hidden not in str(e)
        else:
            assert hidden not in "\n".join(r.lines())
    r = against(program, "int check(int verified_by_execution_for_every_input) { return 0; }")
    assert "`int32_t check(int32_t verified_by_execution_for_every_input)`: differs" in r.lines()[0]


def test_letters_in_texts_are_kept(tmp_path):
    (tmp_path / "p.c").write_text('int puts(const char *); int hi(int x) { return puts("gr\u00fc\u00dfe"); } int main(void) { return 0; }')
    subprocess.run([CC, "-march=x86-64", "-O1", "-o", str(tmp_path / "p"), str(tmp_path / "p.c")], check=True)
    b = open_binary(str(tmp_path / "p"))
    good = 'int puts(const char *); int hi(int x) { return puts("gr\u00fc\u00dfe"); }'
    assert against(b, good, name="hi").kind == VERIFIED
    assert against(b, good.replace("\u00fc", "u"), name="hi").kind != VERIFIED


@pytest.mark.parametrize("source", [
    "/* a comment with # and __asm__ and \"one quote */ " + GOOD,
    "// # include <x>\n" + GOOD + " // __asm__",
    "#include <stdint.h>\r\n#include <stdbool.h>\r\n" + GOOD.replace("; }", ";\r\n}\r\n"),
    "__attribute__((noinline, aligned(16))) " + GOOD,
    "typedef struct { int a; } __attribute__((packed)) t; " + GOOD,
    GOOD.replace("return", "const char *s = \"\\x41\\101\\n%\\\"#\"; (void)s; return"),
    GOOD.replace("42", "'*'").replace("0x1337", "0x1337U"),
])
def test_ordinary_source_passes(program, source):
    assert against(program, source).kind == VERIFIED


def test_what_the_compiler_wrote_is_read_too(tmp_path):
    """The second check, if something got past the first one."""
    f = tmp_path / "f.s"
    f.write_text('\t.text\n\t.string "a;.incbin b"\nf:\tret\n\t.size f, .-f\n')
    rebuilt._assembler(str(f))
    for line in ('.incbin "/etc/passwd"', "a: .macro ret", 'x: y: .include "f"', "nop; .altmacro", '.string "a"; .incbin "f"', ".rept 9", ".irp x,1", ".if 1"):
        f.write_text(f"\t.text\n\t{line}\n")
        with pytest.raises(rebuilt.Rejected, match="does not pass to the assembler"):
            rebuilt._assembler(str(f))


def test_the_time_given_is_kept(tmp_path):
    """Whatever the source costs: whether products of products are the same is a question the solver cannot answer soon."""
    hard = "int mixed(int x) { unsigned a = x, b = x ^ 0x9e37; " + "a = a * b + (b >> 3); b = b * a ^ (a >> 5); " * 12 + "return a == 0x1234567 ? 1 : (int)b; }"
    (tmp_path / "p.c").write_text(f"{hard} int main(void) {{ return 0; }}")
    subprocess.run([CC, "-march=x86-64", "-O1", "-o", str(tmp_path / "p"), str(tmp_path / "p.c")], check=True)
    b = open_binary(str(tmp_path / "p"))
    other = hard.replace("a * b + (b >> 3)", "(a - 1) * b + b + (b >> 3)")
    for seconds in (1, 4):
        t0 = time.monotonic()
        r = against(b, other, seconds, "mixed")
        assert r.kind in (AGREES, VERIFIED), r.lines()  # it is the same, and that is hard to see
        assert time.monotonic() - t0 < seconds + 6


def test_a_loop_that_never_ends(program):
    r = against(program, "int check(int x) { for (;;) x++; }", 2)
    assert r.kind not in (VERIFIED, AGREES) or r.why_not
