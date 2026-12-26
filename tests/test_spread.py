"""Local variables moved apart (spread.py): the code does the same as before, and an address says which one it is of."""

import io
import shutil
import subprocess

import pytest
from elftools.elf.elffile import ELFFile

from maid import rebuilt, spread

SOURCE = """
int sum(int x) { int a[4]; for (int *p = a; p != a + 4; p++) *p = x++; int s = 0; for (int i = 0; i < 4; i++) s += a[i]; return s; }
long many(int a, long b, short c, char d, unsigned e, long f, long g, int h) { char t[24]; for (int i = 0; i < 24; i++) t[i] = i * d; { long a = b + g; int k = h; return a * k + t[c] + e - f; } }
static int inner(int *p, int n) { int k = *p; *p = n; return k; }
int outer(int x) { int y = x + 1, z = 7; int r = inner(&y, 9) + inner(&z, y); return r * 100 + y + z; }
typedef struct { long a, b, c; } three;
long byval(three t, int k) { three u = t; u.b += k; return u.a + u.b * 2 + u.c * 3; }
double half(double x, float y) { double z = x * 0.5; float w = y + 1; return z + w; }
int deep(int n) { int here[3] = {n, n + 1, n + 2}; return n ? deep(n - 1) + here[2] : here[1]; }
int leaf(int n) { long a = n, b = 3; return a * b; }
int room(int n) { char big[5000]; big[n] = n; big[4999] = 1; return big[n] + big[4999]; }
typedef struct { int x, y, z; } p3; typedef struct { char *s; int n; } en; typedef struct { char a[5]; } c5; typedef struct { double d; float f[5]; } df;
int odd(int i, int v) { p3 a[4] = {{1, 2, 3}, {4, 5, 6}}; a[i & 3].y = v; a[(i & 1) + 1].z = 3; p3 b = a[i & 3]; return a[0].y + a[1].y * 3 + a[i & 1].x * 5 + b.z * 7; }
int rows(int i) { char g[3][8] = {{0}}; g[i & 1][i & 7] = 3; short m[2][3][5] = {{{1}}}; m[i & 1][i % 3][i & 3] = 9; return g[0][0] + g[1][i & 3] * 2 + g[(i & 1) + 1][2] + m[0][1][2] + m[i & 1][1][i & 3]; }
int named(int i) { en t[3] = {{"a", 1}, {"b", 2}}; en *q = &t[i & 1]; return q->n + t[i & 1].n * 3 + t[i & 1].s[0]; }
int five(int i) { c5 t[3] = {{"a"}, {"b"}}; t[i & 1].a[i & 3] = 5; df u[3] = {{1}}; u[i & 1].f[i & 3] = 2; u[i & 1].d += i; return t[i & 1].a[2] + t[(i & 1) + 1].a[1] * 2 + u[1].d + u[i & 1].f[i & 3]; }
long next_to(void) { int a = 1, b = 2; long d = (long)&a - (long)&b; return d < 0 ? -d : d; }
"""
ASKS = ["sum(5)", "many(1, 2, 3, 4, 5, 6, 7, 8)", "outer(41)", "byval((three){1, 2, 3}, 4)", "(long)(half(3, 4) * 8)", "deep(6)", "leaf(9)", "room(77)",
        *(f"{f}({i})" for f in ("rows", "named", "five") for i in range(6)), *(f"odd({i}, 9)" for i in range(4))]
FUNCS = "sum many inner outer byval half deep leaf room odd rows named five next_to".split()


def _asm(tmp, cc: str, *more: str) -> tuple[str, dict]:
    if not shutil.which(cc):
        pytest.skip(f"needs {cc}")
    (tmp / "f.c").write_text(SOURCE)
    flags = [f for f in rebuilt._FLAGS if f not in ("-x", "cpp-output")]
    subprocess.run([cc, "-march=x86-64", *flags, *more, "-S", "-o", str(tmp / "f.s"), str(tmp / "f.c")], check=True)
    return (tmp / "f.s").read_text(), _places(tmp, cc, (tmp / "f.s").read_text())


def _places(tmp, cc: str, asm: str) -> dict:
    (tmp / "g.s").write_text(asm)
    subprocess.run([cc, "-march=x86-64", "-c", "-o", str(tmp / "g.o"), str(tmp / "g.s")], check=True)
    return spread.places(ELFFile(io.BytesIO((tmp / "g.o").read_bytes())))


def _run(tmp, cc: str, asm: str) -> list[int]:
    (tmp / "g.s").write_text(asm)
    decl = SOURCE.split("typedef")[1].split("\n")[0]
    (tmp / "m.c").write_text(f"""int printf(const char *, ...); typedef{decl}
int sum(int); long many(int, long, short, char, unsigned, long, long, int); int outer(int); long byval(three, int); double half(double, float); int deep(int);
int leaf(int); int room(int); int odd(int, int); int rows(int); int named(int); int five(int); long next_to(void);
int main(void) {{ {" ".join(f'printf("%ld ", (long)({a}));' for a in [*ASKS, "next_to()"])} return 0; }}""")
    subprocess.run([cc, "-march=x86-64", "-o", str(tmp / "m"), str(tmp / "m.c"), str(tmp / "g.s")], check=True)
    return [int(x) for x in subprocess.run([str(tmp / "m")], check=True, capture_output=True, text=True).stdout.split()]


@pytest.mark.parametrize("cc", ["gcc", "clang"])
def test_the_code_does_the_same(tmp_path, cc):
    asm, known = _asm(tmp_path, cc, "-O0")
    text, there = spread.apart(asm, known)
    assert sorted(known) == sorted(FUNCS) and all(there.values()), there
    before, after = _run(tmp_path, cc, asm), _run(tmp_path, cc, text)
    assert before[:-1] == after[:-1]
    assert before[-1] < spread.ROOM <= after[-1]  # what `&a - &b` says does change
    for name, spans in there.items():
        assert len(spans) == len(known[name])
        assert sorted((n, a % 16) for a, n in spans) == sorted((n, a % 16) for a, n, _ in known[name])  # as aligned as they were
        assert all(a + n + spread.ROOM <= b for (a, n), (b, _) in zip(spans, spans[1:])), (name, spans)


@pytest.mark.parametrize("cc", ["gcc", "clang"])
def test_optimised_code_is_left_alone(tmp_path, cc):
    """It has no place on the stack for every variable, or shares one between two."""
    asm, known = _asm(tmp_path, cc, "-O2")
    text, there = spread.apart(asm, known)
    assert text == asm and not any(there.values())


def test_a_function_that_is_not_as_expected_stays_as_it_was():
    asm = "f:\n\tpushq\t%rbp\n\tmovq\t%rsp, %rbp\n\tcall\tg\n\tmovl\t-4(%rbp), %eax\n\tpopq\t%rbp\n\tret\n\t.size\tf, .-f\n"
    assert spread.apart(asm, {"f": [(-20, 4, False)]}) == (asm, {"f": []})  # it calls with no room of its own set aside
    twice = asm.replace("\tcall\tg\n", "") * 2
    assert spread.apart(twice, {"f": [(-20, 4, False)]})[1] == {"f": []}
    assert spread.apart("nothing here", {"f": [(-20, 4, False)]}) == ("nothing here", {"f": []})


@pytest.mark.parametrize("raw,number", [(b"\x7c", -4), (b"\x6c", -20), (b"\x04", 4), (b"\x9c\x7f", -100), (b"\x80\x01", 128), (b"", None), (b"\x80", None), (b"\x01\x01", None)])
def test_numbers_as_dwarf_writes_them(raw, number):
    assert spread._signed(raw) == number


ARRAY, OTHER = (-64, 36, True), (-28, 8, False)  # from rbp: at -48 to -12, and at -12 to -4


def _moved(code: str, spans=(ARRAY, OTHER), past: bool = False) -> tuple[str, int, int]:
    """The code when spans (of different sizes) were moved apart in a function made of it, and how far each of them went."""
    lines = ["pushq %rbp", "movq %rsp, %rbp", *code.split("; "), "popq %rbp", "ret"]
    asm = "f:\n" + "".join("\t" + x.replace(" ", "\t", 1) + "\n" for x in lines) + "\t.size\tf, .-f\n"
    text, there = spread.apart(asm, {"f": list(spans)}, past)
    assert (text == asm) == (there == {"f": []})
    new = "; ".join(x.strip().replace("\t", " ") for x in text.split("\n")[3:3 + len(code.split("; "))])
    to = {n: at for at, n in there["f"]}
    return new, *(to.get(n, at) - at for at, n, _ in spans)


@pytest.mark.parametrize("code,counted", [
    ("movslq %edi, %rax; addq %rbp, %rax; subq $44, %rax; movl (%rax), %eax", "44"),
    ("addq %rbp, %rax; addq $-44, %rax; movl (%rax), %eax", "-44"),
    ("addq %rbp, %rax; movl -72(%rcx), %edx; movl %edx, -44(%rax)", "-44"),
    ("addq %rbp, %rdx; addq %rdx, %rax; subq $44, %rax; movb $3, (%rax)", "44"),
    ("addq %rbp, %rax; addq %rcx, %rax; leaq -44(%rax), %rdx", "-44"),
    ("addq %rbp, %r8; movl -44(%r8,%rcx,4), %r8d", "-44"),
    ("addq %rbp, %rdx; addq %rdx, %rax; subq $44, %rax; movb $3, (%rax); imulq $3, %rcx, %rcx; movq %rcx, %rdx", "44"),
    ("movl -48(%rbp,%rax,4), %eax", "-48"),
])
def test_places_counted_from_the_frame_pointer(code, counted):
    """As gcc writes the place of an element whose size is none of 1, 2, 4 and 8."""
    new, far, _ = _moved(code)
    assert far < 0 and new == code.replace(counted, str(int(counted) + (far if counted[0] == "-" else -far)))


@pytest.mark.parametrize("code", [
    "addq %rbp, %rax; subq $400, %rax; movl (%rax), %eax",  # in no variable
    "addq %rbp, %rax; movl (%rax), %eax",
    "movl -400(%rbp,%rax,4), %eax",
    "addq %rbp, %rax; imulq %rax, %rcx; subq $44, %rax",  # used in a way that is not followed
    "addq %rbp, %rax; movq %rax, %rcx; movl -44(%rcx), %eax",
    "addq %rbp, %rax; ret",
    "addq %rbp, %rax; cltq; subq $44, %rax",
    "addq %rbp, %rax; mulq %rcx; subq $44, %rax",
    "addq %rbp, %rax; subq $44, %eax",
    "addq %rbp, %rax; imulq %rcx; subq $44, %rax",
    "addq %rbp, %rax; imulq $3, %rax, %rax; subq $44, %rax",
    "movq %rbp, %rax; movl -44(%rax), %eax",
    "movl -44(%rax,%rbp), %eax",
])
def test_a_place_that_is_not_understood_leaves_the_function_alone(code):
    assert _moved(code) == (code, 0, 0)


def test_the_end_of_one_variable_may_be_where_another_begins():
    """clang writes `(&a[9])[-k]` as a place counted from there, and gcc does not."""
    code = "movl -12(%rbp,%rax,4), %eax"
    new, _, far = _moved(code)
    assert new == code.replace("-12", str(far - 12))
    assert _moved(code, past=True) == (code, 0, 0)
    new, far, _ = _moved(code, (ARRAY, (-24, 4, False)), True)  # nothing begins there
    assert far and new == code.replace("-12", str(far - 12))
    new, _, far = _moved(code, ((-64, 36, False), OTHER), True)  # a number on its own is not counted from its end
    assert new == code.replace("-12", str(far - 12))
