"""maid compare: the right reconstruction gets the mark, a wrong one never does, and what cannot be shown is said
(docs/COMPARE.md). The programs are built here; nothing of them is run on the processor, except by the two tests
that hold the interpreter against it, on code generated here."""

import json
import os
import re
import subprocess
import sys

import pytest

import compare_fuzz
import compare_fuzz_calls
from maid import authority, compare, compared, lockstep, rebuilt, report
from maid.binary import open_binary
from maid.cli import main
from maid.compare import AGREES, DIFFERS, MAY, UNTESTED, VERIFIED
from maid.db import connect
from maid.evidence import EvidenceStore

CC = "gcc"  # also when the other tests are run with clang (MAID_TEST_CC): the two do not write the same code, and what is expected here goes by that

HERE = os.path.dirname(__file__)
HEAD = open(os.path.join(HERE, "fixtures", "compare.h")).read()
GLOBALS = """int counter; char gbuf[64] = "seed"; const char *names[4] = {"one", "two", "three", "four"};
const int odd[3] = {1, 3, 5}, even[3] = {2, 4, 6};
"""

# name -> (the function, reconstructions that are wrong). Each function gets the mark against its own source.
RIGHT = {
    "clamp": ("int clamp(int v, int lo, int hi) { if (v < lo) return lo; if (v > hi) return hi; return v; }",
              ["int clamp(int v, int lo, int hi) { if (v > hi) return hi; if (v < lo) return lo; return v; }",
               "int clamp(int v, int lo, int hi) { if (v < lo) return lo; if (v >= hi) return hi - 1; return v; }"]),
    "rare": ("int rare(uint32_t x) { return (int)(x * 7 + 1); }",  # one input in four thousand million
             ["int rare(uint32_t x) { if (x == 0xdeadbeef) return 1; return (int)(x * 7 + 1); }"]),
    "rot": ("uint32_t rot(uint32_t x, int n) { return (x << (n & 31)) | (x >> (-n & 31)); }",
            ["uint32_t rot(uint32_t x, int n) { return (x >> (n & 31)) | (x << (-n & 31)); }"]),
    "mix": ("uint32_t mix(uint32_t h) { h ^= h >> 16; h *= 0x85ebca6b; h ^= h >> 13; return h; }",
            ["uint32_t mix(uint32_t h) { h ^= h >> 16; h *= 0x85ebca6b; h ^= h >> 14; return h; }"]),
    "hexval": ("int hexval(char c) { if (c >= '0' && c <= '9') return c - '0'; if (c >= 'a' && c <= 'f') return c - 'a' + 10; return -1; }",
               ["int hexval(char c) { if (c >= '0' && c <= '9') return c - '0'; if (c >= 'a' && c < 'f') return c - 'a' + 10; return -1; }"]),
    "days": ("int days(int m) { switch (m) { case 2: return 28; case 4: case 6: case 9: case 11: return 30; "
             "default: return m >= 1 && m <= 12 ? 31 : 0; } }",
             ["int days(int m) { switch (m) { case 2: return 28; case 4: case 6: case 9: case 10: return 30; "
              "default: return m >= 1 && m <= 12 ? 31 : 0; } }"]),
    "ptset": ("void ptset(pt *p, int x, int y) { p->x = x; p->y = y * 2; p->z = (short)(x + y); p->f[1] = 7; }",
              ["void ptset(pt *p, int x, int y) { p->x = x; p->y = y * 2; p->z = (short)(x + y); p->f[2] = 7; }"]),
    "unlink1": ("node *unlink1(node *n) { node *r = n->next; if (r) { n->next = r->next; r->next = NULL; } return r; }",
                ["node *unlink1(node *n) { node *r = n->next; if (r) { n->next = r->next; } return r; }",
                 "node *unlink1(node *n) { node *r = n->next; n->next = r->next; r->next = NULL; return r; }"]),
    "mk": ('node *mk(int k, char *name) { node *n = malloc(sizeof *n); if (!n) { puts("no memory"); return NULL; } '
           'n->next = NULL; n->key = k; n->name = name; return n; }',
           ['node *mk(int k, char *name) { node *n = malloc(sizeof *n); n->next = NULL; n->key = k; n->name = name; return n; }',
            'node *mk(int k, char *name) { node *n = malloc(16); if (!n) { puts("no memory"); return NULL; } '
            'n->next = NULL; n->key = k; n->name = name; return n; }']),
    "bump": ("int bump(int by) { counter += by; if (counter > 100) { counter = 0; return 1; } return 0; }",
             ["int bump(int by) { counter += by; if (counter >= 100) { counter = 0; return 1; } return 0; }"]),
    "greet": ('int greet(int n) { if (n < 0) return -1; return printf("n is %d\\n", n); }',
              ['int greet(int n) { if (n < 0) return -1; return printf("n = %d\\n", n); }',
               'int greet(int n) { return printf("n is %d\\n", n); }']),
    "die": ('int die(int code) { if (code == 7) { puts("bad"); exit(2); } return code + 1; }',
            ['int die(int code) { if (code == 7) puts("bad"); return code + 1; }']),
    "load": ("long load(const char *p, char *o) { int fd = open(p, 0); if (fd < 0) return -1; long n = read(fd, o, 16); close(fd); return n; }",
             ["long load(const char *p, char *o) { int fd = open(p, 0); if (fd < 0) return -1; return read(fd, o, 16); }",
              "long load(const char *p, char *o) { int fd = open(p, 0); if (fd <= 0) return -1; long n = read(fd, o, 16); close(fd); return n; }",
              "long load(const char *p, char *o) { int fd = open(p, 2); if (fd < 0) return -1; long n = read(fd, o, 16); close(fd); return n; }"]),
    "slots": ("int slots(int a, int b) { char t[16]; memset(t, 0, 16); t[a & 15] = (char)b; t[3] ^= 1; return t[b & 15] + t[3]; }",
              ["int slots(int a, int b) { char t[16]; memset(t, 0, 16); t[a & 15] = (char)b; t[3] ^= 2; return t[b & 15] + t[3]; }"]),
    "scale": ("int scale(int x) { return (int)(x * 1.5 + 0.5); }", ["int scale(int x) { return (int)(x * 1.5 + 1.5); }"]),
    "home": ('int home(void) { char *h = getenv("HOME"); if (h == NULL) return 0; return h[0] == \'/\'; }',
             ['int home(void) { char *h = getenv("HOME"); return h[0] == \'/\'; }']),
    "magic": ("int magic(const unsigned char *p) { return p[0] == 0x7f && p[1] == 'E' && p[2] == 'L' && p[3] == 'F'; }",
              ["int magic(const unsigned char *p) { return p[0] == 0x7f && p[1] == 'E' && p[2] == 'L'; }"]),
    "divs": ("int divs(int a, int b) { if (b == 0) return 0; return a / b; }", ["int divs(int a, int b) { return b ? a / b : 1; }"]),
    "be32": ("uint32_t be32(const uint8_t *p) { return ((uint32_t)p[0] << 24) | (p[1] << 16) | (p[2] << 8) | p[3]; }",
             ["uint32_t be32(const uint8_t *p) { return ((uint32_t)p[3] << 24) | (p[1] << 16) | (p[2] << 8) | p[0]; }"]),
    # what a call leaves alone
    "first": ("int first(int fd) { char b[16] = {0}; read(fd, b, 16); return b[0]; }",
              ["int first(int fd) { char b[16]; b[0] = 1; read(fd, b, 16); return b[0]; }"]),
    "text": ("int text(int fd) { char b[16]; long n = read(fd, b, 15); if (n <= 0) return -1; b[n] = 0; return b[0] == 'x' && b[1] == 0; }",
             ["int text(int fd) { char b[16]; long n = read(fd, b, 15); if (n < 0) return -1; b[n] = 0; return b[0] == 'x' && b[1] == 0; }"]),
    "length": ("long length(const char *p) { status s; if (stat(p, &s) < 0) return -1; return s.word[6]; }",
               ["long length(const char *p) { status s = {0}; stat(p, &s); return s.word[6]; }"]),
    "fill": ("long fill(int fd, char *p) { return read(fd, p, 4); }",  # the kernel says no to NULL, it does not crash
             ["long fill(int fd, char *p) { if (!p) return 7; return read(fd, p, 4); }"]),
    "missing": ("int missing(const char *p) { return open(p, 0) < 0 && *__errno_location() == 2; }",
                ["int missing(const char *p) { return open(p, 0) < 0 && *__errno_location() == 3; }"]),
    "shut": ("int shut(int fd) { close(fd); return *__errno_location(); }",
             ["int shut(int fd) { int e = *__errno_location(); close(fd); return e; }"]),
}
# The same, but the address of a constant text leaves the function: what follows its end is not compared, so no mark.
TEXTS = {
    "name": ('const char *name(unsigned i) { return i < 4 ? names[i] : "?"; }',
             ['const char *name(unsigned i) { return i < 3 ? names[i] : "?"; }',
              'const char *name(unsigned i) { return i < 4 ? names[i] : "!"; }']),
    "word": ('const char *word(int i) { return i ? "one" : "two"; }', ['const char *word(int i) { return i ? "one" : "twe"; }']),
}
# name -> (function, reconstruction, what the reason for no mark says). None of these may be called verified; they are
# not shown to differ either.
UNMARKED = {
    "sum": ("int sum(const int *a, int n) { int s = 0; for (int i = 0; i < n; i++) s += a[i]; return s; }", None, "a loop runs as often as the input says"),
    "gcd": ("unsigned gcd(unsigned a, unsigned b) { while (b) { unsigned t = a % b; a = b; b = t; } return a; }", None, ""),
    "back": ("int back(int (*f)(int), int x) { if (!f) return -1; return f(x) + 1; }", None, "a call through a pointer"),
    "both": ("int both(int *a, int *b) { *a = 1; *b = 2; return *a; }", "int both(int *a, int *b) { *a = 1; *b = 2; return 1; }", "overlap"),
    "noise": ("int noise(int fd) { char b[16] = {0}; read(fd, b, 16); return b[0] + 1; }",
              "int noise(int fd) { char b[16]; read(fd, b, 16); return b[0] + 1; }", "a stack slot nothing was stored in"),
    "leave": ("void leave(int c) { counter = 5; exit(c); }", "void leave(int c) { exit(c); }", "by the time it calls exit"),
    "table": ("const int *table(int i) { return i ? odd : even; }",
              "static const int o[3] = {1, 9, 9}, e[3] = {2, 9, 9}; const int *table(int i) { return i ? o : e; }", "defines itself"),
    "bytes": ('void bytes(void) { write(1, "ab\\0cd", 5); }', 'void bytes(void) { write(1, "ab\\0xy", 5); }', "defines itself"),
    # the way that crashes hangs on something unknown, and so does the way beside it, which no input takes
    "trap": ("int trap(int x) { char b[64]; if (x != 7777) return x; getentropy(b, 64); if (b[0] != 1) *(volatile int *)0 = 1; return 5; }",
             "int trap(int x) { char b[64]; if (x != 7777) return x; getentropy(b, 64); *(volatile int *)0 = 1; return 5; }", "getentropy"),
    "same": ("int same(const char *p, const char *q) { return strcmp(p, q); }",
             "int same(const unsigned char *p, const unsigned char *q) { while (*p && *p == *q) p++, q++; return *p - *q; }", "which side of zero"),
}
ASM = """
__asm__(".text\\n.globl keeps\\n.type keeps, @function\\nkeeps: mov %edi, %ebx\\n mov %edi, %eax\\n ret\\n.size keeps, .-keeps\\n");
"""


@pytest.fixture(scope="module", params=["-O0", "-O2"])
def program(request, tmp_path_factory):
    d = tmp_path_factory.mktemp("compare")
    (d / "p.c").write_text(HEAD + GLOBALS + "\n".join("__attribute__((noinline)) " + f for f, *_ in [*RIGHT.values(), *TEXTS.values(), *UNMARKED.values()])
                           + ASM + "\nint main(void) { return 0; }\n")
    subprocess.run([CC, "-march=x86-64", request.param, "-w", "-o", str(d / "p"), str(d / "p.c")], check=True)
    return open_binary(str(d / "p"))


def against(b, name: str, source: str, seconds: float = 20):
    lo, size = next((a, n) for a, (s, n) in b.symbols.items() if s == name)
    return compare.compare(b, lo, lo + size, HEAD + source, seconds=seconds)


@pytest.mark.parametrize("name", RIGHT)
def test_its_own_source_gets_the_mark(program, name):
    r = against(program, name, RIGHT[name][0])
    assert r.kind == VERIFIED, r.lines()
    assert "verified by execution" in r.lines()[0] and not r.why_not


@pytest.mark.parametrize("name", TEXTS)
def test_a_text_that_leaves_the_function_gets_no_mark(program, name):
    r = against(program, name, TEXTS[name][0])
    assert r.kind == AGREES and "what follows it was not compared" in " ".join(r.why_not), r.lines()


@pytest.mark.parametrize("name", [*RIGHT, *TEXTS])
def test_a_wrong_reconstruction_is_caught(program, name):
    for source in {**RIGHT, **TEXTS}[name][1]:
        r = against(program, name, source)
        assert r.kind == DIFFERS, (source, r.lines())
        assert "the original" in r.lines()[1] and "the reconstruction" in r.lines()[1]


@pytest.mark.parametrize("name", UNMARKED)
def test_no_mark_where_something_is_open(program, name):
    own, other, why = UNMARKED[name]
    r = against(program, name, other or own, seconds=3)
    assert r.kind == AGREES, r.lines()
    assert why in " ".join(r.why_not), r.lines()


def test_the_input_that_tells_them_apart_is_shown(program):
    r = against(program, "rare", RIGHT["rare"][1][0])
    assert [v & 0xFFFFFFFF for _, v, _ in r.difference.inputs] == [0xDEADBEEF]
    assert "with argument 1 = 0xdeadbeef: the original returns" in r.lines()[1]
    r = against(program, "word", TEXTS["word"][1][0])
    assert "with argument 1 = 0: the original returns 'two', the reconstruction returns 'twe'" in r.lines()[1]
    r = against(program, "greet", RIGHT["greet"][1][0])
    assert "n is" in r.lines()[1] and "n = " in r.lines()[1]


def test_a_difference_that_needs_an_odd_result_is_only_possible(program):
    r = against(program, "same", "int same(const char *p, const char *q) { int r = strcmp(p, q); return r == 77 ? 0 : r; }")
    assert r.kind == DIFFERS, r.lines()  # strcmp may give back 77
    r = against(program, "shut", "int shut(int fd) { if (close(fd) == 5) return -7; return *__errno_location(); }")
    assert r.kind == MAY and any("close returned to be a value it may never be" in ln for ln in r.lines()), r.lines()


def test_past_the_end_of_an_array_c_says_nothing(program):
    r = against(program, "name", 'const char *name(unsigned i) { return i <= 4 ? names[i] : "?"; }')
    assert r.kind == MAY and r.difference.undefined and ("rdi0", 4, 32) in r.difference.inputs, r.lines()


def test_a_difference_there_was_no_time_to_look_into(program, monkeypatch):
    """What a compiler may be behind is only known once that was looked at: until then it may differ. And it is looked at also when
    the search has used up the time."""
    wrong = RIGHT["bump"][1][0]
    r = against(program, "bump", wrong, .01)
    assert r.kind == DIFFERS and r.as_dict()["difference"]["out_of_time"] is False
    once = compare.Comparison.once
    monkeypatch.setattr(compare.Comparison, "once", lambda self, given, trap=False: None)
    r = against(program, "bump", wrong)
    assert r.kind == compare.MAY and "time ran out before it was seen whether a compiler may be behind this" in "\n".join(r.lines())
    monkeypatch.setattr(compare.Comparison, "once", once)
    monkeypatch.setattr(compare.Comparison, "_idle", lambda self, w, a, b: compare.CUT)
    unasked = RIGHT["unlink1"][1][-1]
    r = against(program, "unlink1", unasked)
    assert r.kind == compare.MAY and r.difference.late, r.lines()
    monkeypatch.undo()
    assert against(program, "unlink1", unasked).kind == DIFFERS


def test_registers_a_c_function_would_keep(program):
    r = against(program, "keeps", "int keeps(int x) { return x; }")
    assert r.kind == AGREES and "rbx is not put back, which C cannot say" in r.why_not


def test_a_result_the_callers_use_must_be_returned(tmp_path):
    (tmp_path / "p.c").write_text("__attribute__((noinline)) long wide(long x) { return x * 3; }\n"
                                  "long out; int main(int c, char **v) { out = wide(c) + 1; return 0; }\n")
    subprocess.run([CC, "-march=x86-64", "-O1", "-o", str(tmp_path / "p"), str(tmp_path / "p.c")], check=True)
    b = open_binary(str(tmp_path / "p"))
    assert against(b, "wide", "long wide(long x) { return x * 3; }").kind == VERIFIED
    assert "uses 64 bits of the result" in " ".join(against(b, "wide", "int wide(long x) { return x * 3; }").why_not)
    r = against(b, "wide", "void wide(long x) { }")
    assert r.kind == AGREES and "uses a result the reconstruction does not return" in " ".join(r.why_not)


def test_programs_without_a_fixed_address(tmp_path):
    for flag in ("-pie", "-no-pie"):
        (tmp_path / "p.c").write_text(HEAD + GLOBALS + TEXTS["name"][0] + RIGHT["bump"][0] + "int main(void) { return 0; }")
        subprocess.run([CC, "-march=x86-64", "-O1", "-w", "-fPIC" if flag == "-pie" else "-fno-pic", flag, "-o", str(tmp_path / "p"), str(tmp_path / "p.c")], check=True)
        b = open_binary(str(tmp_path / "p"))
        for name, (own, wrong), kind in ("name", TEXTS["name"], AGREES), ("bump", RIGHT["bump"], VERIFIED):
            assert against(b, name, own).kind == kind
            assert against(b, name, wrong[0]).kind == DIFFERS


def test_the_program_s_functions_and_data_by_address(program):
    at = {n: a for a, (n, _) in program.symbols.items()}
    data = next(a for a, (n, _) in program.data_symbols.items() if n == "counter")
    source = (f"extern int data_{data:x}; int f(int by) {{ data_{data:x} += by; if (data_{data:x} > 100) {{ data_{data:x} = 0; return 1; }} return 0; }}")
    lo = at["bump"]
    r = compare.compare(program, lo, lo + program.symbols[lo][1], source)
    assert r.kind == VERIFIED, r.lines()
    with pytest.raises(rebuilt.Rejected, match="compare it with itself"):
        compare.compare(program, lo, lo + 16, f"int sub_{lo:x}(int); int f(int by) {{ return sub_{lo:x}(by); }}")


@pytest.mark.parametrize("source, why", [
    ('#include "/etc/passwd"\nint f(int x) { return x; }', "preprocessor"),
    ("#define A 1\nint f(int x) { return A; }", "preprocessor"),
    ("??=define A 1\nint f(int x) { return A; }", "preprocessor line"),
    ("%:define A 1\nint f(int x) { return A; }", "preprocessor line"),
    ('int f(int x) { __asm__("nop"); return x; }', "assembler"),
    ("int f(int x) { static int n; return n += x; }", "keeps variables"),
    ("int nowhere(int); int f(int x) { return nowhere(x); }", "neither defines nor imports"),
    ("struct s { long a, b, c; }; int f(struct s x) { return x.a; }", "struct passed by value"),
    ("int f(int x, ...) { return x; }", "variable number"),
    ("int f(int x) { return x }", "does not accept"),
    ("int f(int x) { return 1; } int g(int x) { return 2; }", "defines 2 functions"),
    ("int x;", "variables of its own"),
    ("typedef int t;", "defines no"),
])
def test_what_is_not_accepted(program, source, why):
    lo = next(a for a, (n, _) in program.symbols.items() if n == "clamp")
    with pytest.raises(rebuilt.Rejected, match=why):
        compare.compare(program, lo, lo + program.symbols[lo][1], source)


def test_no_compiler_is_said(program):
    lo = next(a for a, (n, _) in program.symbols.items() if n == "clamp")
    with pytest.raises(rebuilt.Rejected, match="no C compiler"):
        compare.compare(program, lo, lo + 8, RIGHT["clamp"][0], compilers=())


def test_a_function_that_only_crashes_is_not_compared(tmp_path):
    (tmp_path / "p.c").write_text("int boom(int x) { *(volatile int *)0 = x; return 1; } int main(void) { return 0; }")
    subprocess.run([CC, "-march=x86-64", "-O1", "-o", str(tmp_path / "p"), str(tmp_path / "p.c")], check=True)
    r = against(open_binary(str(tmp_path / "p")), "boom", "int boom(int x) { *(volatile int *)0 = x; return 2; }")
    assert r.kind == UNTESTED and "crashes on every input" in " ".join(r.why_not)


def test_a_read_nobody_uses_is_not_hidden_and_not_blamed(tmp_path):
    (tmp_path / "p.c").write_text("__attribute__((noinline)) int pure(int a) { return a * 3; }\n"
                                  "int dead(int *p) { pure(p[0]); return 7; } int main(void) { return 0; }")
    subprocess.run([CC, "-march=x86-64", "-O2", "-o", str(tmp_path / "p"), str(tmp_path / "p.c")], check=True)
    b = open_binary(str(tmp_path / "p"))
    r = against(b, "dead", "int dead(int *p) { int x = p[0]; return 7; }")
    assert r.kind == AGREES and "compiled without optimisation" in " ".join(r.why_not)
    r = against(b, "dead", "int pure(int); int dead(int *p) { pure(p[0]); return 7; }")
    if r.kind == MAY:  # the compiler of the original saw that pure() does nothing else; the one of the C cannot
        assert r.difference.what == "crashes" and r.difference.idle and "nothing" in " ".join(r.lines())
    else:
        assert r.kind == VERIFIED


FORGOTTEN = {  # name -> (the function, the same without its look at p): what is read past the crash shows with one number only
    "one_letter": ("int f(const char *p) { if (!p) return 0; if (p[0] == 47) return 1; return 0; }",
                   "int f(const char *p) { if (p[0] == 47) return 1; return 0; }"),
    "one_number": ("int f(const int *p) { if (!p) return 0; if (*p * 3 + 7 == 1234567) return 5; return 0; }",
                   "int f(const int *p) { if (*p * 3 + 7 == 1234567) return 5; return 0; }"),
    "a_count": ("int f(const char *p) { int k = 0; if (!p) return 0; while (*p++) k++; return k; }",
                "int f(const char *p) { int k = 0; while (*p++) k++; return k; }"),
    "a_call": ("int f(const int *p) { if (!p) return 0; if (p[1] == 77) puts(\"a\"); return 0; }",
               "int f(const int *p) { if (p[1] == 77) puts(\"a\"); return 0; }"),
    "a_length": ("void f(const char *p) { if (p && strlen(p) == 9) counter = 1; }", "void f(const char *p) { if (strlen(p) == 9) counter = 1; }"),
}


@pytest.mark.parametrize("level", ["-O0", "-O2"])
def test_past_a_crash_every_way_on_is_taken(tmp_path, level):
    """What is read where nothing is may be anything: a difference that needs one number to show is still one, and a branch
    on what nobody uses is none."""
    libs = "int puts(const char *); unsigned long strlen(const char *);"
    unused = "int f(const char *p) { volatile int x = p[0] > 3 ? 4 : 5; return 5; }"
    for name, (right, wrong) in {**FORGOTTEN, "unused": ("int f(const char *p) { return 5; }", unused)}.items():
        (tmp_path / "p.c").write_text(f"{libs} int counter; __attribute__((noinline)) {right} int main(void) {{ return 0; }}")
        subprocess.run([CC, "-march=x86-64", "-w", level, "-o", str(tmp_path / "p"), str(tmp_path / "p.c")], check=True)
        b = open_binary(str(tmp_path / "p"))
        r = against(b, "f", f"{libs} extern int counter; {wrong}")
        assert r.kind == (MAY if name == "unused" else DIFFERS), "\n".join([name, *r.lines()])
        assert r.difference.what == "crashes" and r.difference.idle is (name == "unused"), name


def test_past_a_crash_another_input_may_show_what_this_one_does_not(tmp_path, monkeypatch):
    """`counter = 1` changes nothing where the counter is 1 already, as it was on the input tried first on another machine."""
    libs, (right, wrong) = "unsigned long strlen(const char *);", FORGOTTEN["a_length"]
    (tmp_path / "p.c").write_text(f"{libs} int counter; __attribute__((noinline)) {right} int main(void) {{ return 0; }}")
    subprocess.run([CC, "-march=x86-64", "-w", "-O0", "-o", str(tmp_path / "p"), str(tmp_path / "p.c")], check=True)
    b, value = open_binary(str(tmp_path / "p")), lockstep.Input.value
    end = f"{next(a for a, (name, _) in b.data_symbols.items() if name == 'counter') & 0xFFF:03x}]4"
    seen = []

    def one(self, name, bits):
        if name in self.chosen or not (name.startswith("[0x") and name.endswith(end)):
            return value(self, name, bits)
        seen.append(name)
        return 1

    monkeypatch.setattr(lockstep.Input, "value", one)
    r = against(b, "f", f"{libs} extern int counter; {wrong}")
    assert seen and r.kind == DIFFERS, r.lines()


def test_a_branch_on_an_unused_read_is_no_difference():
    """Found by compare_fuzz.py: a helper branches on what was read past the crash, and nothing uses its result."""
    kind, wrong, text = compare_fuzz.one(64750)
    assert not wrong, text


def test_past_a_crash_the_c_may_have_no_meaning():
    """Found by compare_fuzz_calls.py: on the input that shows a difference an int overflows, but before that the C reads what
    nobody uses through a bad pointer. The build that stops at an overflow has to get to it."""
    kind, wrong, text = compare_fuzz_calls.one(72567)
    assert not wrong, text


# ------------------------------------------------------------------ against the processor
def test_random_functions_fuzzed():
    """compare_fuzz.py says what is held against what. The nightly run takes other seeds."""
    start = int.from_bytes(os.urandom(4), "big") if os.environ.get("MAID_FUZZ_SEED") == "random" else 100
    marks = 0
    for seed in range(start, start + 60):
        kind, wrong, text = compare_fuzz.one(seed, 3)
        assert not wrong, f"python tests/compare_fuzz.py {seed} {seed + 1}: {wrong}\n{text}"
        marks += kind.startswith("verified")
    assert marks > 25


# ------------------------------------------------------------------ the command
class User(authority.Terminal):
    def ask(self, prompt):
        return re.search(r"Type (\d{6})", prompt)[1]


@pytest.fixture
def files(program, tmp_path):
    good, bad = tmp_path / "good.c", tmp_path / "bad.c"
    good.write_text(HEAD + RIGHT["clamp"][0] + RIGHT["bump"][0])
    bad.write_text(HEAD + RIGHT["clamp"][1][0] + RIGHT["bump"][0])
    return program.path, str(good), str(bad)


def test_the_command_asks_first(files, capsys):
    path, good, _ = files
    assert main(["compare", path, good, "clamp"]) == 3
    out = capsys.readouterr()
    assert "emulate-code needs your confirmation" in out.err and "verified" not in out.out
    authority.grant("emulate-code", terminal=User())
    assert main(["compare", path, good, "clamp", "bump"]) == 0
    assert capsys.readouterr().out.count("verified by execution") == 2
    assert main(["compare", path, good, "clamp"]) == 3  # one use


def test_the_command_s_answers(files, program, capsys):
    path, good, bad = files
    lo = next(a for a, (n, _) in program.symbols.items() if n == "clamp")
    for args, code in (([bad, "clamp", "bump"], 1), ([good, f"{lo:#x}"], 0), ([good, f"sub_{lo:x}", "--name", "bump"], 1)):
        authority.grant("emulate-code", terminal=User())
        assert main(["compare", path, *args, "--json"]) == code
        rows = json.loads(capsys.readouterr().out)
        assert rows[0]["function"] == lo and rows[0]["verdict"] == ("verified" if code == 0 else "differs")
    assert main(["compare", path, good, "nosuch"]) == 2
    assert main(["compare", path, good, f"{lo + 1:#x}"]) == 2
    assert main(["compare", path, good, "clamp", "bump", "--name", "clamp"]) == 2


def test_the_result_is_evidence_of_the_run(files, program, tmp_path, capsys):
    path, good, bad = files
    out = tmp_path / "run"
    assert main(["run", path, "--out", str(out), "--quiet"]) in (0, 1)
    db = str(out / "maid.db")
    for source in (good, bad):  # the later one stands
        authority.grant("emulate-code", terminal=User())
        main(["compare", path, source, "clamp", "--db", db])
    ev = re.findall(r"stored as (ev:\w+)", capsys.readouterr().out)[-1]
    con = connect(db)
    [row] = compared.load(con)
    assert (row["name"], row["verdict"], row["ev"]) == ("clamp", "differs", ev)
    rec = EvidenceStore(con, program.sha256).get(ev)
    assert rec["tool"] == "compare.run" and "the original returns" in rec["text"]
    assert "clamp" in json.dumps(rec["result"])  # with the source it was made with
    md, _ = report.write(con, str(out))[:2]
    text = open(md).read()
    assert "## Reconstructions run beside the original" in text and ev in text
    assert os.path.exists(out / "evidence" / f"{ev.replace(':', '_')}.txt")


def test_the_command_runs_in_the_fence(files, tmp_path):
    """As a user runs it: a process of its own, confined where this machine can."""
    path, good, _ = files
    state = tmp_path / "state"
    env = {**os.environ, "MAID_STATE_DIR": str(state)}
    authority.grant("emulate-code", terminal=User())
    r = subprocess.run([sys.executable, "-m", "maid", "compare", path, good, "clamp"], env=env, capture_output=True, text=True, timeout=120)
    assert r.returncode == 0 and "verified by execution" in r.stdout, r.stderr
