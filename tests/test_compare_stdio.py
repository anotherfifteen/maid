"""Programs written with the C library's own headers: its variables (stdout, optarg, environ), of which a program that is
not position independent holds a copy, and its functions that a header writes as another."""

import shutil
import subprocess

import pytest

from maid import compare
from maid.binary import open_binary
from maid.compare import AGREES, DIFFERS, VERIFIED

CC = "gcc"  # also when the other tests are run with clang (MAID_TEST_CC): the two do not write the same code, and what is expected here goes by that

HEADERS = "#define _GNU_SOURCE\n" + "".join(f"#include <{h}.h>\n" for h in ("stdio", "stdlib", "string", "unistd", "getopt", "stdarg"))
# the same by hand, as a reconstruction has to say it
SAID = """
typedef unsigned long size_t; extern void *stdout, *stderr, *stdin; extern char *optarg; extern char **environ; int putchar(int); int getchar(void); int puts(const char *);
int fputc(int, void *); int fputs(const char *, void *); int fprintf(void *, const char *, ...); int printf(const char *, ...); int fflush(void *); int feof(void *); int ferror(void *);
void exit(int) __attribute__((noreturn)); int setenv(const char *, const char *, int); int fgetc(void *);
"""
WAYS = {"gcc -O0": (CC, "-O0"), "gcc -O2": (CC, "-O2"), "no pie": (CC, "-O2", "-no-pie", "-fno-pie"), "PIC": (CC, "-O2", "-fPIC"), "clang": ("clang", "-O2")}

# name -> the function, for both
SAME = {
    "nl": "void nl(int c) { putchar(c); }",
    "ret_put": "int ret_put(int c) { return putchar(c); }",
    "key": "int key(void) { return getchar() == 'q'; }",
    "err": 'void err(const char *s) { fprintf(stderr, "error: %s\\n", s); exit(1); }',
    "warn1": 'int warn1(int n) { if (n > 3) fprintf(stderr, "too many: %d\\n", n); return n; }',
    "flush1": "int flush1(void) { return fflush(stdout); }",
    "eof2": "int eof2(void) { return feof(stdin) || ferror(stdin); }",
    "which": "int which(int c) { return fputc(c, c > 9 ? stdout : stderr); }",
    "tell": 'void tell(int bad) { void *o = bad ? stderr : stdout; fputs("ab\\n", o); }',
    "log_or": 'void log_or(void *f) { if (!f) f = stderr; fputs("ab\\n", f); }',
    "log_two": 'void log_two(void *a, void *b, int n) { void *o = n ? a : b; fprintf(o, "ab\\n"); fprintf(o, "%d\\n", n); }',
    "say_if": 'void say_if(const char *s) { if (s) printf("%s", s); }',
    "line_if": 'void line_if(const char *s) { if (s) printf("%s\\n", s); }',
    "say_err": 'void say_err(const char *s) { fprintf(stderr, "%s", s); }',
}
# name -> (the function, one that does something else)
OTHER = {
    "has_arg": ("int has_arg(void) { return optarg != 0; }", "int has_arg(void) { return 1; }"),
    "arg_or": ("char *arg_or(char *d) { if (!optarg) return d; return optarg; }", "char *arg_or(char *d) { return optarg; }"),
    "closed_out": ("int closed_out(void) { if (!stdout) return -1; return 0; }", "int closed_out(void) { return 0; }"),
    "env0": ("int env0(void) { return environ ? 1 : 0; }", "int env0(void) { return 1; }"),
    "ret_put2": ("int ret_put2(int c) { return fputc(c, stderr); }", "int ret_put2(int c) { return putchar(c); }"),
    "msg_e": ("void msg_e(const char *s) { fputs(s, stderr); }", "void msg_e(const char *s) { fputs(s, stdout); }"),
    "tell2": ('void tell2(int bad) { fputs("ab\\n", bad ? stderr : stdout); }', 'void tell2(int bad) { fputs("ab\\n", bad ? stdout : stderr); }'),
    "tell3": ('void tell3(void *f, int bad) { fputs("ab\\n", bad ? stderr : f); }', 'void tell3(void *f, int bad) { fputs("ab\\n", f); }'),
}
# what a call may change behind the back of both, so that they may not be told apart, and get no mark
OPEN = {
    "peek": ("int peek(int c) { int v = ((int *)stdout)[2]; putchar(c); return v; }", "int peek(int c) { putchar(c); return ((int *)stdout)[2]; }"),
    "swap": ("void swap(void *f) { stdout = f; putchar(1); }", "void swap(void *f) { putchar(1); stdout = f; }"),
    "envs": ('int envs(void) { char **e = environ; setenv("A", "b", 1); return e == environ; }', 'int envs(void) { setenv("A", "b", 1); return 1; }'),
}


@pytest.fixture(scope="module", params=WAYS)
def program(request, tmp_path_factory):
    cc, *flags = WAYS[request.param]
    if not shutil.which(cc):
        pytest.skip(f"needs {cc}")
    at = tmp_path_factory.mktemp("stdio")
    (at / "p.c").write_text(HEADERS + "\n".join([*SAME.values(), *(a for a, _ in OTHER.values()), *(a for a, _ in OPEN.values())]) + "\nint main(void) { return 0; }\n")
    subprocess.run([cc, "-march=x86-64", *flags, "-w", "-o", str(at / "p"), str(at / "p.c")], check=True)
    return open_binary(str(at / "p"))


def against(b, name: str, source: str):
    lo, size = next((a, n) for a, (s, n) in b.symbols.items() if s == name)
    return compare.compare(b, lo, lo + size, SAID + source, seconds=6)


@pytest.mark.parametrize("name", SAME)
def test_its_own_source_gets_the_mark(program, name):
    r = against(program, name, SAME[name])
    assert r.kind == VERIFIED, r.lines()


@pytest.mark.parametrize("name", OTHER)
def test_a_variable_of_the_library_may_hold_anything(program, name):
    r = against(program, name, OTHER[name][1])
    assert r.kind == DIFFERS, r.lines()
    assert against(program, name, OTHER[name][0]).kind == VERIFIED


@pytest.mark.parametrize("name", OPEN)
def test_no_mark_where_a_call_may_change_one(program, name):
    for source in OPEN[name]:
        r = against(program, name, source)
        assert r.kind != VERIFIED, r.lines()
    assert against(program, name, OPEN[name][0]).kind == AGREES


def test_a_program_may_have_a_printf_of_its_own_variables(tmp_path):
    """A variable of the program that is called stdout is no stream of the library."""
    (tmp_path / "p.c").write_text("int fputc(int, void *); static void *volatile stdout_; __attribute__((noinline)) int own(int c) { return fputc(c, stdout_); } int main(void) { return own(3); }")
    subprocess.run([CC, "-march=x86-64", "-O2", "-w", "-o", str(tmp_path / "p"), str(tmp_path / "p.c")], check=True)
    b = open_binary(str(tmp_path / "p"))
    r = against(b, "own", "int own(int c) { return putchar(c); }")
    assert r.kind == DIFFERS, r.lines()


@pytest.mark.parametrize("was,other", [('printf("%s", s)', "fputs(s, stdout)"), ('printf("%s\\n", s)', "puts(s)"), ('fprintf(stderr, "%s", s)', "fputs(s, stderr)")])
def test_a_text_that_may_be_null(tmp_path, was, other):
    """printf prints (null) for it, and the function that only prints a text reads from address 0. gcc writes one as the other."""
    (tmp_path / "p.c").write_text(f"{HEADERS} void say(const char *s) {{ {was}; }} void say_it(const char *s) {{ if (s) {was}; }} void both(void) {{ fflush(stdout); fflush(stderr); }} int main(void) {{ return 0; }}")
    subprocess.run([CC, "-march=x86-64", "-O2", "-fno-builtin", "-w", "-o", str(tmp_path / "p"), str(tmp_path / "p.c")], check=True)
    b = open_binary(str(tmp_path / "p"))
    r = against(b, "say", f"void say(const char *s) {{ {other}; }}")
    assert r.kind == AGREES and any("NULL" in x for x in r.why_not), r.lines()
    r = against(b, "say_it", f"void say_it(const char *s) {{ if (s) {other}; }}")
    assert r.kind == VERIFIED, r.lines()
