"""What callers do with a result: a reconstruction that returns less than they use is another function to them, and one that
returns what they use must not be refused for what they only seem to use (docs/COMPARE.md, "What a mark rests on")."""

import shutil
import subprocess
from dataclasses import replace

import pytest

from maid import compare, resultuse
from maid.binary import open_binary
from maid.compare import AGREES, VERIFIED

CC = "gcc"  # also when the other tests are run with clang (MAID_TEST_CC): the two do not write the same code, and what is expected here goes by that

HEAD = """
int counter; typedef struct { long a, b; } pr; typedef struct { double a, b; } dd; typedef void (*fn)(void); typedef struct { void (*f)(int); } vt;
int printf(const char *, ...); int puts(const char *); int vprintf(const char *, __builtin_va_list); void exit(int); long strlen(const char *); double sqrt(double); double pow(double, double);
"""
# gcc looks into the functions of a file and calls them as it likes; a caller in another file does not know them
APART = ["-fno-ipa-ra", "-fno-inline", "-fno-ipa-cp", "-fno-ipa-icf", "-fno-ipa-pure-const", "-fno-ipa-sra", "-fcf-protection=none"]


def built(tmp_path, source: str, *flags: str, cc: str = CC):
    (tmp_path / "p.c").write_text(HEAD + source + ("" if " main(" in source else "\nint main(int c, char **v) { hh(c); return 0; }\n"))
    subprocess.run([cc, "-march=x86-64", "-O2", "-w", *(APART if cc == CC else ["-fno-inline"]), *flags, "-o", str(tmp_path / "p"), str(tmp_path / "p.c"), "-lm"], check=True)
    return open_binary(str(tmp_path / "p"))


def place(b, name: str) -> tuple[int, int]:
    lo, size = next((a, n) for a, (s, n) in b.symbols.items() if s == name)
    return lo, lo + size


def why(b, name: str, kind: str, bits: int) -> str:
    lo, hi = place(b, name)
    return " / ".join(resultuse.reasons(b, lo, hi, kind, bits))


# (the original, its callers, what the reconstruction returns, the reason)
USED = {
    "handed straight on in rdx": ("pr f(long x) { counter = x; pr p = {x * 3, x * 5}; return p; }",
                                  "void g(long a, long b, long c) { counter = a + b * c; } void hh(long x) { pr r = f(x); g(1, 2, r.b); }", ("int", 64), "second result register"),
    "a function called at once": ("void a1(void) { counter = 1; } void a2(void) { counter = 2; } fn f(int x) { return x ? a1 : a2; }",
                                  "void hh(int x) { f(x)(); counter++; }", ("nothing", 0), "a result the reconstruction does not return"),
    "a method called at once": ("void a1(int x) { counter = x; } vt v1 = {a1}; vt *f(int x) { return &v1; }",
                                "void hh(int x) { f(x)->f(3); counter++; }", ("nothing", 0), "a result the reconstruction does not return"),
    "half of it first, then all": ("long f(long x) { counter = x; return x * 3; }", "int A; long B; void hh(long x) { long r = f(x); A = r; B = r; }", ("int", 32), "64 bits"),
    "half of it asked about first": ("long f(long x) { counter = x; return x * 3; }", "long B; void hh(long x) { long r = f(x); if ((int)r == -1) return; B = r; }", ("int", 32), "64 bits"),
    "a double for a float": ("double f(int x) { counter = x; return x ? 2.0 : 4.0; }", "double B; void hh(int x) { B = f(x) + 1; }", ("float", 32), "64 bits"),
    "in a part put elsewhere": ("long f(long x) { counter = x; return x * 3; }",
                                "long B; volatile int mode; __attribute__((cold)) void cc(int x) { counter = x; }\n"
                                "void hh(long x) { long r = f(x); if (__builtin_expect(mode, 0)) { B = r; cc(3); cc(4); return; } counter = 5; }", ("int", 32), "64 bits"),
    "only by the last of 70 callers": ("long f(long x) { counter = x; return x * 3; }",
                                       "int A; " + "\n".join(f"void c{i}(long x) {{ A = f(x + {i}); }}" for i in range(70)) + "\nlong B; void hh(long x) { B = f(x); }",
                                       ("int", 32), "64 bits"),
    "in one case of a switch": ("long f(long x) { counter = x; return x * 3; }",
                                "long B; volatile int k; void hh(long x) { long r = f(x); switch (k) { case 0: counter = 4; break; case 1: counter ^= 3; break; case 2: puts(\"a\"); break;\n"
                                "case 3: puts(\"b\"); break; case 4: B = r; break; case 5: counter--; break; case 6: puts(\"c\"); break; case 7: counter *= 9; } }", ("int", 32), "64 bits"),
    "by the caller's caller, past a jump": ("long f(long x) { counter = x; return x * 3; }",
                                            "long B; long mid(long x) { counter = 1; return f(x + 1); } void hh(long x) { B = mid(x); }", ("int", 32), "64 bits"),
    "as the number printf is given": ("double f(int x) { counter = x; return x / 3.0; }", 'void hh(int x) { printf("%f\\n", f(x)); }', ("nothing", 0), "a floating-point result"),
    "by a function that saves it first": ("double f(int x) { counter = x; return x / 3.0; }",
                                          "double B; void keep(double d) { puts(\"x\"); B = d; } void hh(int x) { keep(f(x)); }", ("nothing", 0), "a floating-point result"),
    "through a pointer to such a function": ("double f(int x) { counter = x; return x / 3.0; }",
                                             "double B; void keep(double d) { B = d; } void (*volatile to)(double) = keep; void hh(int x) { to(f(x)); }", ("nothing", 0), "a floating-point result"),
    "the low half through xorps": ("double f(int x) { counter = x; return x / 3.0; }", "double B; void hh(int x) { B = -f(x); }", ("float", 32), "64 bits"),
    "moved, and then given back": ("dd f(int x) { counter = x; dd p = {x, x + 0.5}; return p; }",
                                   "double B; __attribute__((noinline)) double y_of(int x) { return f(x).b; } void hh(int x) { B = y_of(x); }", ("float", 64), "second result register"),
    "as the second part of the caller's own": ("double f(int x) { counter = x; return x + 0.5; }",
                                               "double B; __attribute__((noinline)) dd both(int x) { dd p = {1.0, f(x)}; return p; } void hh(int x) { dd p = both(x); B = p.a - p.b; }",
                                               ("nothing", 0), "a floating-point result"),
    "an argument handed back": ("double f(double x, double *o) { *o = x * 3; return x; }", "double A, B; void hh(double x) { B = f(x, &A) + 1; }", ("nothing", 0), "what xmm0 holds after"),
    "a second one handed back": ("dd f(double x, double y) { counter = 1; dd p = {x * 3, y}; return p; }", "double B; void hh(double x) { dd r = f(x, 7.5); B = r.b; }", ("float", 64), "what xmm1 holds after|a second result register"),
    "a third one handed back": ("pr f(long x, long y, long z) { counter = x; pr p = {x * 3, z}; return p; }", "long B; void hh(long x) { pr r = f(x, 2, 7); B = r.b; }", ("int", 64), "what rdx holds after"),
    "given back by the function it is handed to": (
        "double f(int x) { counter = x; return x / 3.0; }",
        "double B; __attribute__((noinline)) double pick(double d, int c) { if (c > 5) return d; counter = c; return 1.5; } void hh(int x) { B = pick(f(x), x); }", ("nothing", 0), "a floating-point result"),
    "by a function with dots, after a text that is no format": (
        "double f(int x) { counter = x; return x ? 2.0 : 4.0; }",
        'double B; __attribute__((noinline)) void st(const char *a, const char *u, ...) { __builtin_va_list l; __builtin_va_start(l, u); B = __builtin_va_arg(l, double); __builtin_va_end(l); puts(a); puts(u); }\n'
        'void hh(int x) { st("temp", "C", f(x)); counter++; }', ("nothing", 0), "a floating-point result"),
    "by one that takes texts up to a NULL": (
        "pr f(int x) { counter = x; pr p = {x, (long)(x ? \"one\" : \"two\")}; return p; }",
        '__attribute__((noinline)) void cat(const char *a, ...) { __builtin_va_list l; __builtin_va_start(l, a); for (const char *s = a; s; s = __builtin_va_arg(l, const char *)) puts(s); __builtin_va_end(l); }\n'
        'void hh(int x) { cat("a", "b", f(x).b, (char *)0); counter++; }', ("int", 64), "second result register"),
    "by one that takes some before it calls vprintf": (
        "pr f(int x) { counter = x; pr p = {x, x * 5}; return p; }",
        '__attribute__((noinline)) void tag(const char *a, ...) { __builtin_va_list l; __builtin_va_start(l, a); long k = __builtin_va_arg(l, long); k += __builtin_va_arg(l, long); counter = k; vprintf(a, l); __builtin_va_end(l); }\n'
        'void hh(int x) { tag("a", 1L, f(x).b); counter++; }', ("int", 64), "second result register"),
    "pushed as the first thing after the call": (
        "long f(void) { return counter * 0x100000001L; }",
        "long B; __attribute__((noinline)) void g7(int a, int b, int c, int d, int e, int g, long h, int i) { B = h + i; } __attribute__((noinline)) void to(void) { g7(1, 2, 3, 4, 5, 6, f(), 7); }\n"
        "void hh(int x) { counter = x; to(); }", ("int", 32), "64 bits"),
    "by another name, in a library": ("long f(long x) { counter = x; return x * 3; }\nlong g(long) __attribute__((alias(\"f\")));", "long B; void hh(long x) { B = g(x); }", ("int", 32), "64 bits", "-shared", "-fPIC"),
    "a printer of its own, whose format is not the last with a name": (
        "double f(int x) { counter = x; return x + .5; }",
        '__attribute__((noinline)) void rep(const char *fmt, const char *who, ...) { __builtin_va_list l; printf("%s: ", who); __builtin_va_start(l, who); vprintf(fmt, l); __builtin_va_end(l); }\n'
        'void hh(int x) { rep("%f\\n", "main", f(x)); }', ("nothing", 0), "uses a floating-point result"),
    "a printer of its own that takes a double before the format": (
        "double f(int x) { counter = x; return x + .5; }",
        '__attribute__((noinline)) void lg(double at, const char *fmt, ...) { __builtin_va_list l; printf("[%8.3f] ", at); __builtin_va_start(l, fmt); vprintf(fmt, l); __builtin_va_end(l); }\n'
        'void hh(int x) { lg(1.5, "temp %f\\n", f(x)); }', ("nothing", 0), "uses a floating-point result"),
    "a printer of its own that takes a double out itself": (
        "double f(int x) { counter = x; return x + .5; }",
        '__attribute__((noinline)) void meter(const char *fmt, ...) { __builtin_va_list l; __builtin_va_start(l, fmt); vprintf(fmt, l); printf("%f\\n", __builtin_va_arg(l, double)); __builtin_va_end(l); }\n'
        'void hh(int x) { meter("value ", f(x)); }', ("nothing", 0), "uses a floating-point result"),
}


@pytest.mark.parametrize("name", USED)
def test_what_callers_use_is_seen(tmp_path, name):
    original, callers, returns, reason, *flags = USED[name]
    b = built(tmp_path, original + "\n" + callers, *flags)
    lo, hi = next((a, a + n) for a, (s, n) in b.symbols.items() if s in ("f", "g"))
    got = " / ".join(resultuse.reasons(b, lo, hi, *returns))
    assert any(r in got for r in reason.split("|")), got


# what clang writes there says the same; of the others it works out what the caller gets by itself, or writes a call that is no evidence
CLANGS = ["handed straight on in rdx", "moved, and then given back", "as the second part of the caller's own", "a third one handed back", "given back by the function it is handed to",
          "by a function with dots, after a text that is no format", "by one that takes texts up to a NULL", "pushed as the first thing after the call"]


@pytest.mark.skipif(not shutil.which("clang"), reason="needs clang")
@pytest.mark.parametrize("name", CLANGS)
def test_and_as_clang_writes_it(tmp_path, name):
    original, callers, returns, reason = USED[name]
    b = built(tmp_path, original + "\n" + callers, cc="clang")
    assert reason in why(b, "f", *returns), why(b, "f", *returns)


# (the original, its callers, what it returns): callers in which something reads the register, but not the result
UNUSED = {
    "printf with no numbers of that kind": ("double f(int x) { counter = x; return x / 3.0; }", 'void hh(int x) { f(x); printf("%d\\n", counter); }', ("nothing", 0)),
    "the count of them, for a function with dots": (
        "double f(int x) { counter = x; return x / 3.0; }",
        "int sum(int n, ...) { __builtin_va_list a; __builtin_va_start(a, n); int s = 0; while (n--) s += __builtin_va_arg(a, int); return s; }\n"
        "void hh(int x) { f(x); counter = sum(2, x, 5); }", ("nothing", 0)),
    "a push that only makes room": ("int f(int x) { counter = x; return x * 7; }", 'void next(void) { puts("a"); puts("b"); } void hh(int x) { f(x); next(); }', ("nothing", 0)),
    "a third argument nobody gave": ("pr f(long x) { counter = x; pr p = {x * 3, x * 5}; return p; }",
                                     "long two(long a, long b) { counter = a; return strlen((char *)a) + b; } void hh(long x) { long r = f(x).a; two(r, 2); }", ("int", 64)),
    "overwritten on every way": ("long f(long x) { counter = x; return x * 3; }", "int A; void hh(long x) { A = f(x); if (A > 3) A = counter; else A = 7; }", ("int", 32)),
    "a sum of ints made with lea": ("int f(int x) { counter = x; return x * 3; }", "int A; void hh(int x) { A = f(x) + 5; }", ("int", 32)),
    "a function of its own like printf": (
        "pr f(long x) { counter = x; pr p = {x * 3, x * 5}; return p; }",
        '__attribute__((noinline)) void say(int k, const char *t, ...) { __builtin_va_list l; __builtin_va_start(l, t); vprintf(t, l); __builtin_va_end(l); counter = k; }\n'
        'void hh(long x) { if (f(x).a > 9) { say(1, "large\\n"); counter++; } else say(2, "small %d\\n", 3); }', ("int", 64)),
    "one that looks for the % itself": (
        "pr f(long x) { counter = x; pr p = {x * 3, x * 5}; return p; }",
        '__attribute__((noinline)) void show(const char *t, __builtin_va_list l) { for (; *t; t++) if (*t == \'%\') { counter += __builtin_va_arg(l, int); t++; } else counter ^= *t; }\n'
        '__attribute__((noinline)) void say(int k, const char *t, ...) { __builtin_va_list l; __builtin_va_start(l, t); show(t, l); __builtin_va_end(l); counter = k; }\n'
        'void hh(long x) { if (f(x).a > 9) { say(1, "large\\n"); counter++; } else say(2, "small %d\\n", 3); }', ("int", 64)),
    "al is 0 by the way the code came": (
        "double f(int x) { counter = x; return x / 3.0; }",
        "__attribute__((noinline)) double add(int n, ...) { __builtin_va_list a; __builtin_va_start(a, n); double s = 0; while (n--) s += __builtin_va_arg(a, double); return s; }\n"
        "__attribute__((noinline)) int zero(int x) { return x & 3; } void hh(int x) { f(x); if (!zero(x)) add(0, 1, 2); }", ("nothing", 0)),
    "a library's function without one": ("double f(int x) { counter = x; return x / 3.0; }", 'void hh(int x) { f(x); puts("done"); exit(3); }', ("nothing", 0)),
    "one call for many texts, with al set before": (  # as gcc -Os shares it between the branches
        "double f(int x) { counter = x; return x / 3.0; }",
        '__attribute__((noinline)) void add(const char *s, ...) { counter += *s; __builtin_va_list a; __builtin_va_start(a, s); vprintf(s, a); __builtin_va_end(a); }\n'
        'void hk(int); void hh(int x) { hk(x); }\n__asm__(".text\\n.globl hk\\n.type hk, @function\\nhk: push %rbx\\n mov %edi, %ebx\\n call f\\n" '
        + " ".join(f'"cmp ${k}, %ebx\\n je 1{k}f\\n"' for k in range(5)) + ' "10: lea t(%rip), %rdi\\n xor %eax, %eax\\n jmp 9f\\n" '
        + " ".join(f'"1{k}: lea t+{k}(%rip), %rdi\\n xor %eax, %eax\\n jmp 9f\\n"' for k in range(1, 5))
        + ' "9: call add\\n pop %rbx\\n ret\\n.size hk, .-hk\\n.section .rodata\\nt: .string \\"abcdef\\"\\n.text\\n");', ("nothing", 0)),
}


@pytest.mark.parametrize("name", UNUSED)
def test_what_callers_do_not_use_is_no_reason(tmp_path, name):
    original, callers, returns = UNUSED[name]
    b = built(tmp_path, original + "\n" + callers)
    assert why(b, "f", *returns) == ""


@pytest.mark.skipif(not shutil.which("clang"), reason="needs clang")
@pytest.mark.parametrize("name", UNUSED)
def test_nor_as_clang_writes_it(tmp_path, name):
    original, callers, returns = UNUSED[name]
    b = built(tmp_path, original + "\n" + callers, cc="clang")
    assert why(b, "f", *returns) == ""


def test_a_function_that_makes_no_result_has_none_to_use(tmp_path):
    """The program itself may be wrong, or rax may hold what the caller put there: neither is the function's doing."""
    b = built(tmp_path, 'void f(int x) { counter = x; }\nlong B; long hold(void) { long r; __asm__("mov $5, %%eax; call f" : "=a"(r) :: "rdi", "memory"); return r; }\nvoid hh(int x) { B = hold(); }',
              "-no-pie")
    assert why(b, "f", "nothing", 0) == ""


def test_the_mark_is_kept_back(tmp_path):
    b = built(tmp_path, "long f(long x) { return x * 3; }\nlong B; void hh(long x) { long r = f(x); if ((int)r == -1) return; B = r; }")
    r = compare.compare(b, *place(b, "f"), "int f(long x) { return x * 3; }")
    assert r.kind == AGREES and "uses 64 bits of the result" in " ".join(r.why_not), r.lines()
    assert compare.compare(b, *place(b, "f"), "long f(long x) { return x * 3; }").kind == VERIFIED


def test_what_is_too_long_to_read_is_not_taken_as_read(tmp_path):
    """A format whose `%f` comes after 4,200 letters, and a switch whose 1,500th case uses the result."""
    b = built(tmp_path, "double f(int x) { counter = x; return x / 3.0; }\nvoid hh(int x) { printf(\"" + "a" * 4200 + "%f\\n\", f(x)); }")
    assert "a floating-point result" in why(b, "f", "nothing", 0)
    cases = " ".join(f"case {k}: counter ^= {k * 77 + 3}; puts(\"{k}\"); break;" if k != 1500 else "case 1500: B = r; break;" for k in range(1600))
    b = built(tmp_path, "long f(long x) { counter = x; return x * 3; }\nlong B; volatile int k; void hh(long x) { long r = f(x); switch (k) { "
              + cases + " default: __builtin_unreachable(); } }")
    assert why(b, "f", "nothing", 0)


def test_callers_beyond_what_is_read_of_a_program(tmp_path, monkeypatch):
    source = "int f(int x) { counter = x; return x * 3; }\nint B; void hh(int x) { f(x); }\n__attribute__((aligned(4096))) void last(int x) { B = f(x); }"
    assert "uses a result" in why(built(tmp_path, source), "f", "nothing", 0)
    monkeypatch.setattr("maid.binary.MAX_SWEEP_INSNS", 60)
    assert "larger than maid reads whole" in why(built(tmp_path, source), "f", "nothing", 0)


def test_too_many_callers_is_said(tmp_path):
    b = built(tmp_path, "long f(long x) { counter = x; return x * 3; }\nint A; void hh(long x) { A = f(x); }")
    c = resultuse.Callers(b, *place(b, "f"), steps=1)
    c.uses()
    assert "more callers than maid looks through" in " ".join(c.why)


@pytest.mark.parametrize("more,flags,says", [
    ("long (*volatile tab)(long) = f; long hh(long x) { return tab(x); }", (), "a call through a pointer"),
    ("void take(long (*g)(long)) { counter = g(1); } void hh(long x) { take(f); }", (), "a call through a pointer"),
    ("int hh(long x) { return (int)f(x); }", (), ""),
    ("int hh(long x) { counter = x; return 0; }", (), "no call to it was found"),
    ("int hh(long x) { return (int)f(x); }", ("-shared", "-fPIC", "-fno-semantic-interposition"), "from outside this file"),
])
def test_calls_nobody_looks_at_are_said_to_be_so(tmp_path, more, flags, says):
    b = built(tmp_path, "long f(long x) { return x * 3; } " + more, *flags)
    lo, hi = place(b, "f")
    said = resultuse.unseen(b, lo)
    assert says in said and bool(says) == bool(said)
    r = compare.compare(b, lo, hi, "int f(long x) { return x * 3; }", seconds=5)
    assert r.kind == VERIFIED and (said in "\n".join(r.lines()))
    whole = compare.compare(b, lo, hi, "long f(long x) { return x * 3; }", seconds=5)
    assert whole.kind == VERIFIED and "not looked at" not in "\n".join(whole.lines())


def test_no_case_of_a_switch_lies_inside_an_instruction(tmp_path):
    """Where a table ends is guessed when nothing says so, and what follows it is read as more cases then."""
    b = built(tmp_path, "double f(int x) { counter = x; return x / 3.0; }\nvoid hh(int x) { f(x); switch (x) { " + " ".join(f"case {k}: puts(\"{k * 7}\" + (counter & 1)); break;" for k in range(9)) + " } }")
    at, table = next((a, t) for a, t in b.jump_table_details().items() if place(b, "hh")[0] <= a < place(b, "hh")[1])
    c = resultuse.Callers(b, *place(b, "f"))
    c.b.jump_tables().pop(at, None)
    before = c._ways(at)
    b.jump_table_details()[at] = replace(table, targets=type(table.targets)([*table.targets, table.targets[0] + 1]))
    assert before and c._ways(at) == before
