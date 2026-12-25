"""The digest that is equal only for the same code (samecode.py): what a knowledge-base match needs
before it may name a function."""

import os
import shutil
import subprocess
import sys

import pytest

from maid.binary import Binary
from maid.inventory import inventory
from maid.samecode import compared, digest

CC = os.environ.get("MAID_TEST_CC", "gcc")

LIB = r"""
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#define KEEP __attribute__((noinline))
int state_a, state_b;
static const unsigned char tab_a[16] = {3,1,4,1,5,9,2,6,5,3,5,8,9,7,9,3};
static const unsigned char tab_b[16] = {3,1,4,1,5,9,2,6,5,3,5,8,9,7,9,4};
KEEP int step_up(int x) { for (int i = 0; i < 9; i++) x = x * 0x1235 + i; return x; }
KEEP int step_down(int x) { for (int i = 0; i < 9; i++) x = x * 0x1235 - i; return x; }
/* pairs that look alike and are not: a constant, a callee, a string, a table */
KEEP int set2key(char *p) { memset(p, 0, 0x480); p[1] = 2; puts("key schedule ready"); return p[3] ^ 0x1357; }
KEEP int set3key(char *p) { memset(p, 0, 0x480); p[1] = 3; puts("key schedule ready"); return p[3] ^ 0x1357; }
KEEP int encrypt(char *p) { int r = step_up(p[0]); r ^= 0x2468; puts("block done"); p[1] = r; return r + 0x1111; }
KEEP int decrypt(char *p) { int r = step_down(p[0]); r ^= 0x2468; puts("block done"); p[1] = r; return r + 0x1111; }
KEEP int say_open(char *p) { int r = strlen(p) * 0x333; printf("cannot open %s\n", p); return r + p[0]; }
KEEP int say_read(char *p) { int r = strlen(p) * 0x333; printf("cannot read %s\n", p); return r + p[0]; }
KEEP int look_a(char *p) { int r = 0x777; for (int i = 0; p[i]; i++) r += tab_a[p[i] & 15]; puts("looked"); return r; }
KEEP int look_b(char *p) { int r = 0x777; for (int i = 0; p[i]; i++) r += tab_b[p[i] & 15]; puts("looked"); return r; }
/* two that are the same code: which global a function uses is layout */
KEEP int count_a(int n) { state_a += n * 0x1001; printf("%d\n", state_a); return state_a & 0xfff; }
KEEP int count_b(int n) { state_b += n * 0x1001; printf("%d\n", state_b); return state_b & 0xfff; }
/* functions that call each other, a switch, a function's address */
int is_odd(unsigned n);
KEEP int is_even(unsigned n) { if (!n) { puts("even"); return 1; } return is_odd(n - 1) + 0x100; }
KEEP int is_odd(unsigned n) { if (!n) { puts("odd"); return 0; } return is_even(n - 1) + 0x200; }
KEEP int ops(int op, int x) {
    switch (op) {
    case 0: return x + 0x1000; case 1: return x * 0x2003; case 2: puts("two"); return x - 1; case 3: return x ^ 0x3333;
    case 4: return x << 3; case 5: return step_up(x); case 6: return x / 7; case 7: return ~x; default: return 0; }
}
static int by_len(const void *a, const void *b) { return (int)strlen(*(char **)a) - (int)strlen(*(char **)b); }
KEEP void sort_len(char **v, int n) { qsort(v, n, sizeof *v, by_len); puts("sorted by length"); }
"""
NAMES = ("step_up step_down set2key set3key encrypt decrypt say_open say_read look_a look_b count_a count_b is_even is_odd "
         "ops sort_len").split()
MAIN = r"""
#include <stdio.h>
%s
int main(int argc, char **argv) {
    char buf[0x500] = {0}; int r = 0; %s
    return r + set2key(buf) + set3key(buf) + encrypt(buf) + decrypt(buf) + say_open(buf) + say_read(buf) + look_a(buf)
        + look_b(buf) + count_a(argc) + count_b(argc) + is_even(argc) + ops(argc, 3) + (sort_len(argv, argc), 0);
}
"""


def _build(d, name, extra, body, *flags):
    (d / "lib.c").write_text(LIB)
    protos = "\n".join(f"int {n}();" for n in NAMES if n != "sort_len") + "\nvoid sort_len();"
    (d / f"{name}.c").write_text(MAIN % (protos + extra, body))
    subprocess.run([CC, "-std=gnu17", "-O1", "-w", "-o", str(d / name), str(d / f"{name}.c"), str(d / "lib.c"), *flags], check=True)
    return str(d / name)


@pytest.fixture(scope="module")
def builds(tmp_path_factory):
    if shutil.which(CC) is None:
        pytest.skip("no C compiler")
    d = tmp_path_factory.mktemp("same")
    one = _build(d, "one", "", "")
    # the same objects at other addresses, among other code, strings and data
    pad = "\n" + "\n".join(f'__attribute__((noinline)) int pad{k}(int x) {{ static int s; printf("padding {k} %d", s += x); '
                           f"return x * {k + 5}; }}" for k in range(40)) + "\nchar big[70000] = {1};"
    two = _build(d, "two", pad, " ".join(f"r += pad{k}(r);" for k in range(40)))
    fixed = _build(d, "fixed", pad, " ".join(f"r += pad{k}(r);" for k in range(40)), "-no-pie", "-fno-pie")
    shutil.copy(two, two + ".strip")
    subprocess.run(["strip", two + ".strip"], check=True)
    return {"one": one, "two": two, "strip": two + ".strip", "fixed": fixed}


def _digests(path):
    b = Binary(path)
    return {f.name: digest(b, f.lo) for f in inventory(b) if f.name in NAMES}


def test_the_same_function_linked_elsewhere_has_the_same_digest(builds):
    one, two = _digests(builds["one"]), _digests(builds["two"])
    assert set(one) == set(NAMES) and None not in one.values()
    assert one == two


def test_stripping_changes_no_digest(builds):
    full, bare = Binary(builds["two"]), Binary(builds["strip"])
    for f in inventory(full):
        if f.name in NAMES:
            assert digest(bare, f.lo) == digest(full, f.lo), f.name


def test_near_twins_differ(builds):
    d = _digests(builds["one"])
    for a, b in (("set2key", "set3key"), ("encrypt", "decrypt"), ("say_open", "say_read"), ("look_a", "look_b"),
                 ("step_up", "step_down"), ("is_even", "is_odd")):
        assert d[a] != d[b], (a, b)


def test_which_global_is_layout_not_code(builds):
    d = _digests(builds["one"])
    assert d["count_a"] == d["count_b"]


def test_a_fixed_address_build_gives_every_function_a_digest(builds):
    d = _digests(builds["fixed"])
    assert None not in d.values() and d["set2key"] != d["set3key"] and d["encrypt"] != d["decrypt"]


def test_code_that_is_not_known_has_no_digest(builds):
    b = Binary(builds["one"])
    f = next(f for f in inventory(b) if f.name == "ops")
    assert digest(b, f.lo + 1) is None  # not the start of a function


TABLES = r"""
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
struct kind { const char *name; const struct kind *next; unsigned char type[200]; };
static const struct kind plain_b = {"utf-16", 0, {[58] = 1}}, plain_a = {"latin-1", &plain_b, {[58] = 1}};
static const struct kind space_b = {"utf-16", 0, {[58] = 2}}, space_a = {"latin-1", &space_b, {[58] = 1}};
static const unsigned short big_a[3000] = {1, 2, 3, [2990] = 7}, big_b[3000] = {1, 2, 3, [2990] = 8};
__attribute__((noinline)) int find_plain(const char *n) {
    int r = 0x1234; for (const struct kind *k = &plain_a; k; k = k->next) if (!strcmp(k->name, n)) r += k->type[n[1]]; return r; }
__attribute__((noinline)) int find_space(const char *n) {
    int r = 0x1234; for (const struct kind *k = &space_a; k; k = k->next) if (!strcmp(k->name, n)) r += k->type[n[1]]; return r; }
__attribute__((noinline)) int sum_a(int n) { int r = 0x999; for (int i = 0; i < n; i++) r += big_a[i]; puts("sum"); return r; }
__attribute__((noinline)) int sum_b(int n) { int r = 0x999; for (int i = 0; i < n; i++) r += big_b[i]; puts("sum"); return r; }
static void *(*const use_a[2])() = {(void *(*)())malloc, (void *(*)())free};
static void *(*const use_b[2])() = {(void *(*)())strdup, (void *(*)())free};
__attribute__((noinline)) int via_a(int n) { for (int i = 0; i < 2; i++) if (use_a[i](n + 0x777) == 0) puts("none"); return n; }
__attribute__((noinline)) int via_b(int n) { for (int i = 0; i < 2; i++) if (use_b[i](n + 0x777) == 0) puts("none"); return n; }
int main(int c, char **v) { return find_plain(v[0]) + find_space(v[0]) + sum_a(c) + sum_b(c) + via_a(c) + via_b(c); }
"""


def test_all_of_a_table_and_what_it_points_to_counts(tmp_path):
    """expat's findEncoding and findEncodingNS: one byte apart, two pointers and 58 bytes into a table."""
    if shutil.which(CC) is None:
        pytest.skip("no C compiler")
    (tmp_path / "t.c").write_text(TABLES)
    d = []
    for flags in ([], ["-no-pie"]):
        exe = str(tmp_path / "t")
        subprocess.run([CC, "-std=gnu17", "-O1", "-fPIE", "-w", "-o", exe, str(tmp_path / "t.c"), *flags], check=True)
        b = Binary(exe)
        got = {f.name: digest(b, f.lo) for f in inventory(b)
               if f.name in ("find_plain", "find_space", "sum_a", "sum_b", "via_a", "via_b")}
        assert None not in got.values() and len(set(got.values())) == 6
        d.append(got)
    assert d[0]["sum_a"] == d[1]["sum_a"] and d[0]["find_plain"] == d[1]["find_plain"]
    subprocess.run([CC, "-std=gnu17", "-O1", "-w", "-c", "-o", exe, str(tmp_path / "t.c")], check=True)
    b = Binary(exe)  # not linked yet: where its references go is not in the bytes
    assert {digest(b, f.lo) for f in inventory(b) if f.kind == "func"} == {None}


# pairs a review found that differ in one thing the digest once left out
PAIRS = r"""
#include <stdio.h>
#include <string.h>
#define F __attribute__((noinline))
struct s { char pad[0x120]; void *a, *b; };
static const long row_a[8] = {5, 2, 3, 4, 5, 6, 7, 8}, row_b[8] = {5, 9, 9, 9, 9, 9, 9, 9};
static const long mid_a[8] = {1, 2, 3, 4, 5, 6, 7, 8}, mid_b[8] = {1, 2, 9, 9, 9, 9, 9, 9};
static const int few_a[8] = {1, 2, 3, 4, 5, 6, 7, 8}, few_b[8] = {1, 9, 9, 9, 9, 9, 9, 9};
static const char names_a[3][8] = {"alpha", "beta", "gamma"}, names_b[3][8] = {"alpha", "xxxx", "yyyyy"};
static const unsigned char bytes_a[8] = {'r', 0, 1, 2, 3}, bytes_b[8] = {'r', 0, 7, 8, 9};
static int clear_a[25], clear_b[50];
static const long long wide_a[2] __attribute__((aligned(16))) = {1, 2}, wide_b[2] __attribute__((aligned(16))) = {1, 3};
F long row1(long i) { puts("row"); return row_a[i] + 0x777; }
F long row2(long i) { puts("row"); return row_b[i] + 0x777; }
F long mid1(long i) { puts("mid"); return mid_a[i] + 0x777; }
F long mid2(long i) { puts("mid"); return mid_b[i] + 0x777; }
F long few1(long i) { puts("few"); return few_a[i] + 0x777; }
F long few2(long i) { puts("few"); return few_b[i] + 0x777; }
F long third(void) { puts("third"); return *(volatile const long *)&mid_a[2] * *(volatile const long *)&mid_b[2]; }
F void off1(struct s *p) { puts("off"); p->a = &row_a; }
F void off2(struct s *p) { puts("off"); p->b = &row_a; }
F int names1(int i) { return puts(names_a[i]) + 0x777; }
F int names2(int i) { return puts(names_b[i]) + 0x777; }
F int bytes1(int i) { puts("bytes"); return bytes_a[i] + 0x777; }
F int bytes2(int i) { puts("bytes"); return bytes_b[i] + 0x777; }
F void clear1(void) { puts("clear"); for (volatile int *p = clear_a; p != clear_a + 25; p++) *p = 7; }
F void clear2(void) { puts("clear"); for (volatile int *p = clear_b; p != clear_b + 50; p++) *p = 7; }
F void wide1(void *p) { puts("wide"); __asm__("movdqu (%0), %%xmm0; pmaxsd %1, %%xmm0; movdqu %%xmm0, (%0)" :: "r"(p), "m"(wide_a) : "xmm0", "memory"); }
F void wide2(void *p) { puts("wide"); __asm__("movdqu (%0), %%xmm0; pmaxsd %1, %%xmm0; movdqu %%xmm0, (%0)" :: "r"(p), "m"(wide_b) : "xmm0", "memory"); }
F int mul1(int x) { puts("mul"); return x * 0x404100; }
F int mul2(int x) { puts("mul"); return x * 0x404140; }
int main(int c, char **v) {
    struct s x; char b[16] = {0}; off1(&x); off2(&x); clear1(); clear2(); wide1(b); wide2(b); mul1(c); mul2(c);
    return row1(c) + row2(c) + mid1(c) + mid2(c) + few1(c) + few2(c) + third() + names1(c) + names2(c) + bytes1(c) + bytes2(c);
}
"""


@pytest.mark.parametrize("flags", [["-fPIE", "-pie"], ["-fno-pie", "-no-pie"], ["-O2", "-fPIE", "-pie"], ["-Os", "-fno-pie", "-no-pie"]])
def test_twins_a_review_found_are_never_surely_the_same(tmp_path, flags):
    if shutil.which(CC) is None:
        pytest.skip("no C compiler")
    (tmp_path / "p.c").write_text(PAIRS)
    exe = str(tmp_path / "p")
    subprocess.run([CC, "-std=gnu17", "-O1", "-w", "-fno-tree-vectorize", *flags, "-o", exe, str(tmp_path / "p.c")], check=True)
    b = Binary(exe)
    got = {f.name: compared(b, f.lo) for f in inventory(b) if f.name[:-1] in
           ("row", "mid", "few", "off", "names", "bytes", "clear", "wide", "mul")}
    assert len(got) == 18
    for n in {n[:-1] for n in got}:
        one, two = got[n + "1"], got[n + "2"]
        assert one[0] != two[0] or not (one[1] or two[1]), n
    assert got["row1"][1] and got["few1"][1] and got["off1"][1] and got["names1"][1] and got["bytes1"][1]  # and still backs a name
    assert not got["mid1"][1]  # another function reads its third entry: nothing in a stripped file says where it ends


def test_a_file_without_symbols_for_its_tables_proves_nothing_about_them(tmp_path):
    if shutil.which(CC) is None:
        pytest.skip("no C compiler")
    (tmp_path / "p.c").write_text(PAIRS)
    exe = str(tmp_path / "p")
    subprocess.run([CC, "-std=gnu17", "-O1", "-w", "-o", exe, str(tmp_path / "p.c")], check=True)
    b = Binary(exe)
    at = {f.name: f.lo for f in inventory(b)}
    full = {n: compared(b, at[n]) for n in ("row1", "mul1")}
    subprocess.run(["strip", exe], check=True)
    b = Binary(exe)
    assert compared(b, at["row1"]) == (full["row1"][0], False) and compared(b, at["mul1"]) == full["mul1"] == (full["mul1"][0], True)


def test_threads_that_ask_at_once_get_the_same_digests(builds):
    from concurrent.futures import ThreadPoolExecutor
    want = {f.lo: compared(b, f.lo) for b in [Binary(builds["two"])] for f in inventory(b) if f.kind == "func"}
    old = sys.getswitchinterval()
    sys.setswitchinterval(1e-6)
    try:
        for _ in range(3):
            b = Binary(builds["two"])
            inventory(b)
            with ThreadPoolExecutor(8) as ex:
                assert dict(zip(want, ex.map(lambda lo: compared(b, lo), want))) == want
    finally:
        sys.setswitchinterval(old)


def test_a_switch_that_leads_to_unknown_code_has_no_digest(builds, monkeypatch):
    import dataclasses
    b = Binary(builds["one"])
    f = next(f for f in inventory(b) if f.name == "ops")
    known = b.jump_table_details()
    if not any(f.lo <= a < f.hi for a in known):
        pytest.skip("this compiler made no jump table")
    assert compared(b, f.lo)[1]
    guessed = Binary(builds["one"])
    monkeypatch.setattr(guessed, "jump_table_details", lambda: {
        a: dataclasses.replace(t, status="candidates") for a, t in known.items()})
    assert compared(guessed, f.lo)[0] and not compared(guessed, f.lo)[1]  # its later cases may differ
    b = Binary(builds["one"])
    outside = next(s.end for s in b.sections if s.exec) + 0x1000000
    changed = {a: dataclasses.replace(t, targets=(*t.targets[:-1], outside)) for a, t in known.items()}
    monkeypatch.setattr(b, "jump_table_details", lambda: changed)
    assert digest(b, f.lo) is None
