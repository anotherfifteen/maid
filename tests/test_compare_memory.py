"""What `maid compare` makes of where things lie in memory (a block given back, a program that is loaded anywhere, two
local variables) and of what a call can and cannot give back. The wrong reconstructions were once called verified, by a
reviewer who set out to get that, and the right ones were once called different."""

import ctypes
import random
import shutil
import subprocess
import time
from types import SimpleNamespace

import pytest

from maid import compare, fills, libcalls, rebuilt
from maid import symex as sx
from maid.binary import open_binary
from maid.compare import AGREES, DIFFERS, MAY, VERIFIED
from test_compare_library import HEAD, MORE

CC = "gcc"  # also when the other tests are run with clang (MAID_TEST_CC): the two do not write the same code, and what is expected here goes by that

EXTRA = """
int dup2(int, int); int fork(void); void _exit(int) __attribute__((noreturn)); int setenv(const char *, const char *, int); long atol(const char *);
unsigned long strtoul(const char *, char **, int);
"""
GLOBALS = 'int counter; char gbuf[64] = "seed"; void prints_some(void) { puts("hi"); }\n'
WAYS = {"gcc -O0": (CC, "-O0"), "gcc -O2": (CC, "-O2"), "clang": ("clang", "-O2")}
G0, G2, CL = WAYS

# name -> (the function, a reconstruction, what may be said of it, how the program was compiled if not every way)
CASES = {
    # a block that was given back, and one that may lie where it did
    "alias_free": ("int alias_free(char **q, char **r) { char *p = malloc(8); if (!p) return -1; *q = p; free(*r); char *s = malloc(8); if (!s) return -2; return s == p; }",
                   "int alias_free(char **q, char **r) { char *p = malloc(8); if (!p) return -1; *q = p; free(*r); char *s = malloc(8); if (!s) return -2; return 0; }", {DIFFERS, AGREES}, G0, G2),
    "stale": ("long stale(void) { char *p = malloc(8); if (!p) return 0; long k = (long)p; free(p); char *q = malloc(8); if (!q) return 0; return (long)q == k; }",
              "long stale(void) { char *p = malloc(8); if (!p) return 0; free(p); char *q = malloc(8); return 0; }", {DIFFERS}, G0),
    "late_write": ("long late_write(void) { long *p = malloc(8); if (!p) return -1; free(p); long *q = malloc(8); if (!q) return -2; q[0] = 1; p[0] = 2; return q[0]; }",
                   "long late_write(void) { long *p = malloc(8); if (!p) return -1; free(p); long *q = malloc(8); if (!q) return -2; q[0] = 1; p[0] = 2; return 1; }", {DIFFERS, AGREES}, G0),
    "late_store": ("long late_store(long *a, long *b) { free(a); long *p = malloc(8); if (!p) return -1; *p = 0; *b = 1; return *p; }",
                   "long late_store(long *a, long *b) { free(a); long *p = malloc(8); if (!p) return -1; *p = 0; *b = 1; return 0; }", {DIFFERS, AGREES, MAY}, G0, G2),  # gcc 15 leaves this malloc out
    "list_drop": ("int list_drop(list *l) { node *h = l->head; if (!h) return 0; l->head = h->next; free(h); node *t = l->tail; if (t) t->next = 0; node *n = malloc(24); if (!n) return -1; n->key = 3; "
                  "n->next = l->head; if (t) t->key = 9; return n->key; }",
                  "int list_drop(list *l) { node *h = l->head; if (!h) return 0; l->head = h->next; free(h); node *t = l->tail; if (t) t->next = 0; node *n = malloc(24); if (!n) return -1; n->key = 3; "
                  "n->next = l->head; if (t) t->key = 9; return 3; }", {AGREES}, G0),
    "free_early": ("void free_early(int *p, int *q) { int v = *p; free(q); *p = v + 1; }", "void free_early(int *p, int *q) { free(q); *p = *p + 1; }", {DIFFERS, MAY, AGREES}),
    "two_blocks": ("long two_blocks(char **a) { char *p = malloc(8), *r = malloc(8); if (!p || !r) return 0; a[0] = p; free(a[1]); char *q = malloc(8); if (!q) return 0; return q == r; }",
                   "long two_blocks(char **a) { char *p = malloc(8), *r = malloc(8); if (!p || !r) return 0; a[0] = p; free(a[1]); char *q = malloc(8); if (!q) return 0; return 0; }", {VERIFIED}, G0),
    "setname": ("int setname(node *n, const char *s) { char *t = strdup(s); if (!t) return -1; free(n->next); n->next = (node *)t; return 0; }", None, {VERIFIED}),
    "setname2": ("void setname2(node *n, const char *s) { free(n->next); n->next = (node *)strdup(s); }", None, {VERIFIED}),
    "drop1": ("int drop1(node *n) { node *h = n->next; if (!h) return 0; int k = h->key; n->next = h->next; free(h); return k; }", None, {VERIFIED}),
    "leaks": ("int leaks(void) { node *p = malloc(24); if (!p) return -1; p->next = 0; node *q = malloc(24); if (!q) return -2; q->next = p; return 0; }", None, {VERIFIED}, G0),
    "leaks2": ("int leaks2(void) { node *p = malloc(24); if (!p) return -1; p->next = 0; node *q = malloc(24); if (!q) return -2; q->next = p; return 0; }", None, {VERIFIED, MAY}, G2),  # and these
    # where the program and the library lie
    "lib_shift": ("int lib_shift(int x) { return 1; }", "int lib_shift(int x) { unsigned long lim = 0x300000000000UL << (x & 1); return (unsigned long)puts < lim; }", {DIFFERS, AGREES}),
    "lib_which": ("int lib_which(int x) { return 1; }", "int lib_which(int x) { unsigned long lim = x ? 0x300000000000UL : 0x400000000000UL; return (unsigned long)puts < lim; }", {DIFFERS, AGREES}),
    "lib_add": ("int lib_add(int x) { return 1; }", "int lib_add(int x) { long k = -(0x300000000000L << (x & 1)); return (long)puts + k < 0; }", {DIFFERS, AGREES}),
    "lib_given": ("int lib_given(unsigned long x) { return x >> 63 ? 0 : 1; }", "int lib_given(unsigned long x) { x |= 0x300000000000UL; return x >> 63 ? 0 : (unsigned long)puts < x; }", {DIFFERS, AGREES}),
    "lib_lanes": ("int lib_lanes(void) { return 1; }", "int lib_lanes(void) { union { void *p; _Complex float c; } u; u.p = (void *)puts; union { float f; int i; } r; r.f = __imag__ u.c; return r.i < 0x3000; }", {DIFFERS, AGREES}),
    "lib_high": ("int lib_high(void) { return (unsigned long)puts >> 44 == 7; }", "int lib_high(void) { return 0; }", {DIFFERS, AGREES}),
    "own_shift": ("int own_shift(int x) { return 1; }", "int own_shift(int x) { unsigned long lim = 0x560000000000UL << (x & 1); return (unsigned long)gbuf < lim; }", {DIFFERS, AGREES}),
    "own_high": ("int own_high(void) { return (unsigned long)gbuf >> 40 == 0x55; }", "int own_high(void) { return 1; }", {DIFFERS, AGREES}),
    "own_table": ("int own_table(int i) { return 1; }", "static const volatile long K[2] = {-0x560000000000, -0x560000000000}; int own_table(int i) { const volatile long *p = &K[i & 1]; long v = (long)p + *p; return v < 0; }",
                  {DIFFERS, AGREES}),
    "stack_high": ("int stack_high(void) { return 1; }", "int stack_high(void) { volatile int a; return (unsigned long)&a > 0x600000000000UL; }", {DIFFERS, AGREES}),
    "stack_lib": ("int stack_lib(int x) { return 1; }", "int stack_lib(int x) { volatile int a; return (unsigned long)&a > (unsigned long)puts; }", {DIFFERS, AGREES}),
    "errno_low": ("int errno_low(int x) { return 1; }", "int errno_low(int x) { return (unsigned long)__errno_location() < (0x300000000000UL << (x & 1)); }", {DIFFERS, AGREES}),
    "own_text": ("int own_text(const char *s) { static const char none[] = \"none\"; return s == none; }", None, {AGREES}),
    "own_code": ("int own_code(int x) { return 1; }", "int other_one(int x) { return x + 1; } int own_code(int x) { return ((unsigned char *)other_one)[0] != 0; }", {DIFFERS, AGREES}),
    "own_labels": ("int own_labels(int x) { return 1; }", "int own_labels(int x) { a: ; if (x) counter; b: ; return &&b >= &&a; }", {DIFFERS, AGREES, MAY}),
    # which of two local variables is the first
    "loc_gt": ("int loc_gt(void) { return 1; }", "int loc_gt(void) { volatile int a = 1, b = 2; return (unsigned long)&a > (unsigned long)&b; }", {DIFFERS, AGREES}),
    "loc_lt": ("int loc_lt(void) { return 1; }", "int loc_lt(void) { volatile int a = 1, b = 2; return (unsigned long)&a < (unsigned long)&b; }", {DIFFERS, AGREES, MAY}),
    "loc_next": ("int loc_next(void) { return 1; }", "int loc_next(void) { volatile int a = 1, b = 2; volatile int *p = &a + 1, *q = &b + 1, *r = &a, *s = &b; return p == s || q == r; }", {DIFFERS, AGREES, MAY}),
    "loc_diff": ("int loc_diff(void) { return 4; }", "int loc_diff(void) { volatile int a = 1, b = 2; long d = (long)&a - (long)&b; return d < 0 ? -d : d; }", {DIFFERS, AGREES}),
    "loc_bits": ("int loc_bits(void) { return 1; }", "int loc_bits(void) { volatile int a = 1, b = 2; return ((long)&a & 4) != ((long)&b & 4); }", {DIFFERS, AGREES}),
    "loc_neg": ("int loc_neg(void) { return 1; }", "int loc_neg(void) { volatile int a = 1, b = 2; return -(long)&a + (long)&b + 4 == 0 || (~(long)&b) + (long)&a == 3; }", {DIFFERS, AGREES}),
    "loc_told": ("int loc_told(void) { return 1; }", "static int after(volatile int *a) { volatile int b = 1; return a > &b; } int loc_told(void) { volatile int a = 1; return after(&a); }", {DIFFERS, AGREES}),
    "loc_sum": ("int loc_sum(int x) { int a[4]; for (int *p = a; p != a + 4; p++) *p = x++; int s = 0; for (int *p = a; p < a + 4; p++) s += *p; return s; }", None, {VERIFIED}, G0, G2),
    "loc_len": ("static int len(const char *a, const char *e) { int n = 0; while (a < e && *a) { a++; n++; } return n; } int loc_len(int x) { char b[4]; b[0] = x; b[1] = x >> 8; b[2] = x >> 16; b[3] = 0; return len(b, b + 4); }",
                None, {VERIFIED}, G0, G2),
    # what only a type of the reconstruction says, a page that may not be there, and errno
    "aligned4": ("int aligned4(const int *p) { int s = 0; for (int i = 0; i < 4; i++) s += p[i]; return s; }",
                 "typedef struct { int a[4]; } __attribute__((aligned(16))) w4; int aligned4(const w4 *p) { int s = 0; for (int i = 0; i < 4; i++) s += p->a[i]; return s; }", {AGREES}),
    "wide4": ("int wide4(const int *p) { int s = 0; for (int i = 0; i < 8; i++) s += p[i]; return s; }",
              "typedef union { int a[8]; long double z; } w8; int wide4(const w8 *p) { int s = 0; for (int i = 0; i < 8; i++) s += p->a[i]; return s; }", {AGREES}),
    "far_read": ("int far_read(const int *p) { return p[0]; }", "int far_read(const int *p) { int v = p[250000]; return p[0]; }", {AGREES}),
    # what a call can give back
    "dup_to": ("int dup_to(int fd) { if (dup2(fd, 1) != 1) return -1; return 0; }", "int dup_to(int fd) { if (dup2(fd, 1) == -1) return -1; return 0; }", {MAY, AGREES}),
    "to_start": ("int to_start(int fd) { return lseek(fd, 0, 0) != 0; }", "int to_start(int fd) { return lseek(fd, 0, 0) == -1; }", {MAY, AGREES}),
    "wait_for": ("int wait_for(int p) { int st; if (p <= 0) return -2; if (waitpid(p, &st, 0) != p) return -1; return st >> 8 & 255; }",
                 "int wait_for(int p) { int st; if (p <= 0) return -2; if (waitpid(p, &st, 0) < 0) return -1; return st >> 8 & 255; }", {MAY, AGREES}),
    "forks": ("int forks(void) { int st, p = fork(); if (p < 0) return -1; if (p == 0) _exit(3); if (waitpid(p, &st, 0) != p) return -2; return 0; }",
              "int forks(void) { int st, p = fork(); if (p < 0) return -1; if (p == 0) _exit(3); if (waitpid(p, &st, 0) == -1) return -2; return 0; }", {MAY, AGREES}),
    "ten": ('int ten(void) { return atoi("10") > 5; }', 'int ten(void) { atoi("10"); return 1; }', {MAY, AGREES}, G0, G2),
    "ten2": ('int ten2(void) { return atoi("10") > 5; }', 'int ten2(void) { atoi("10"); return 0; }', {DIFFERS, MAY}, G0, G2),
    "same_env": ('int same_env(void) { char *p = getenv("A"); char *q = getenv("A"); return p == q; }', 'int same_env(void) { getenv("A"); getenv("A"); return 1; }', {MAY, AGREES}),
    # the place strchr finds in a text, of which the reconstruction has a copy of its own
    "past_end": ('static const char ta[] = "ab\\0cd"; int past_end(int c) { char *p = strchr(ta, c); return p ? p[3] : 0; }',
                 'static const char ta[] = "ab\\0xy"; int past_end(int c) { char *p = strchr(ta, c); return p ? p[3] : 0; }', {DIFFERS, AGREES}),
    "past_num": ('static const char tb[] = "10\\0cd"; int past_num(void) { char *e; strtol(tb, &e, 10); return e[1]; }',
                 'static const char tb[] = "10\\0xy"; int past_num(void) { char *e; strtol(tb, &e, 10); return e[1]; }', {DIFFERS, AGREES, MAY}),
    # a zero that a compiler puts between two fields, and one that the program puts there
    "counts": ("int counts(void) { return counter == 5; }", None, {VERIFIED}),
    "ends_it": ("int ends_it(char *p, long n, char c) { p[n] = c; p[n + 1] = 0; return 1; }", "int ends_it(char *p, long n, char c) { p[n] = c; return 1; }", {DIFFERS}),
    "clears": ("void clears(holes *p) { memset(p, 0, sizeof *p); }", "void clears(holes *p) { p->a = 0; p->b = 0; p->c = 0; }", {MAY, AGREES}),
    "vowel": ('int vowel(int c) { return strchr("aeiou", c) != 0; }', None, {VERIFIED, MAY}),
    "says": ('long says(void) { return strtol("10", 0, 10); }', None, {VERIFIED, MAY}),
    # more memory than there can be: an int below zero, made longer
    "zeros": ("void *zeros(int n) { char *p = malloc(n); if (p) memset(p, 0, n); return p; }", None, {VERIFIED, AGREES, MAY}),
    "zero4": ("int *zero4(int n) { int *p = malloc(n * 4L); if (p) memset(p, 0, n * 4L); return p; }", None, {VERIFIED, AGREES, MAY}),
    "copies": ("void *copies(const void *s, int n) { void *p = malloc(n); if (!p) return 0; memcpy(p, s, n); return p; }", None, {VERIFIED, AGREES}),
    "both": ("int *both(int n, int m) { if (m < 1) return 0; int *p = calloc(n, m); if (!p) return 0; p[0] = 1; return p; }",
             "int *both(int n, int m) { if (m < 1) return 0; int *p = calloc(n, m); if (!p || n < 0) return 0; p[0] = 1; return p; }", {VERIFIED, AGREES}),
    "none_of": ("int none_of(int n) { return calloc(n, 0) != 0; }", "int none_of(int n) { return calloc(n, 0) != 0 && n >= 0; }", {DIFFERS}, G0),
    # what is given to free: NULL, a block, or nothing that a program may go on from
    "drops": ("void drops(node *p) { p->key = p->next->key; free(p); }", None, {VERIFIED, AGREES, MAY}),
    "drops3": ("void drops3(node *p) { free(p->next); p->next = 0; free(p->next); p->next = 0; free(*(void **)gbuf); *(void **)gbuf = 0; }", None, {VERIFIED, AGREES, MAY}),
    "gives": ("int gives(node *p) { free(p); return 1; }", "int gives(node *p) { free(p); return (unsigned long)p >> 47 == 0; }", {VERIFIED}),
    "gives0": ("int gives0(node *p) { free(p); return 1; }", "int gives0(node *p) { free(p); return p != 0; }", {DIFFERS}),
    "frees_more": ("int frees_more(node *t) { char *p = malloc(64); if (!p) return -1; int r = snprintf(p, 64, \"%d\\n\", t->key); puts(p); free(p); return r; }",
                   "int frees_more(node *t) { char *p = malloc(64); if (!p) return -1; int r = snprintf(p, 64, \"%d\\n\", t->key); puts(p); free(p); free(t); return r; }", {DIFFERS}),
    # a check for NULL that was forgotten: no compiler leaves out a write that others can see
    "unasked": ("void unasked(node *t) { if (t->next) t->next->key = 1; }", "void unasked(node *t) { t->next->key = 1; }", {DIFFERS}),
    "unasked2": ("void unasked2(node *t) { if (t->next) t->next->next->key = 1; }", "void unasked2(node *t) { t->next->next->key = 1; }", {DIFFERS}),
    "unasked3": ("void unasked3(int *out, int v) { if (out) *out = v; counter = v; }", "void unasked3(int *out, int v) { *out = v; counter = v; }", {DIFFERS}),
    "unasked4": ("node *unasked4(int k) { node *p = malloc(24); if (!p) return 0; p->key = k; return p; }", "node *unasked4(int k) { node *p = malloc(24); p->key = k; return p; }", {DIFFERS}),
    "asked_late": ("void asked_late(node *p, node *q) { p->key = q->key; free(p); }", None, {VERIFIED, MAY}),
    "frees8": ("void frees8(void **p) { " + " ".join(f"free(p[{k}]);" for k in range(8)) + " }", None, {VERIFIED}),
    # the address of a variable, met in memory
    "is_buf": ("int is_buf(node *p) { if ((char *)p->next == gbuf) { ((char *)p->next)[1] = 1; return 5; } return 0; }",
               "int is_buf(node *p) { if ((char *)p->next == gbuf) { ((char *)p->next)[1] = 2; return 5; } return 0; }", {DIFFERS, AGREES}),
    "is_buf2": ("int is_buf2(char **p) { if (*p == gbuf) { gbuf[0] = 0; return 5; } return 0; }", "int is_buf2(char **p) { if (*p == gbuf) { gbuf[1] = 0; return 5; } return 0; }", {DIFFERS, AGREES}),
    # a block that nothing is read from, which a compiler leaves out
    "twice1": ("int twice1(int n) { char *p = malloc(16); if (!p) return -1; p[0] = n; free(p); p = malloc(16); if (!p) return -3; p[0] = n; p[1] = 0; puts(p); return 0; }", None, {VERIFIED, AGREES, MAY}),
    "twice2": ("int twice2(int n) { char *p = malloc(16), *q; if (!p) return -1; q = malloc(16); if (!q) { free(p); return -2; } q[0] = n; q[1] = 0; puts(q); free(p); free(q); return 0; }", None, {VERIFIED, AGREES, MAY}),
    "one_code": ("int one_code(int n) { char *p = malloc(16); if (!p) return -1; p[0] = n; p[1] = 0; puts(p); return 0; }",
                 "int one_code(int n) { char *p = malloc(16); if (!p) return -2; p[0] = n; p[1] = 0; puts(p); return 0; }", {DIFFERS}),
    "says2": ('int says2(void) { return strtoul("-5", 0, 0) < 9; }', None, {VERIFIED, MAY}),
}


@pytest.fixture(scope="module")
def programs(tmp_path_factory):
    made = {}

    def get(way: str):
        if way not in made:
            cc, *flags = WAYS[way]
            if not shutil.which(cc):
                pytest.skip(f"needs {cc}")
            at = tmp_path_factory.mktemp("memory")
            (at / "p.c").write_text(HEAD + MORE + EXTRA + GLOBALS + "\n".join(c[0] for c in CASES.values()) + "\nint main(void) { return 0; }\n")
            subprocess.run([cc, "-march=x86-64", *flags, "-w", "-o", str(at / "p"), str(at / "p.c")], check=True)
            made[way] = open_binary(str(at / "p"))
        return made[way]
    return get


def against(b, name: str, source: str, seconds: float = 6):
    lo, size = next((a, n) for a, (s, n) in b.symbols.items() if s == name)
    return compare.compare(b, lo, lo + size, HEAD + MORE + EXTRA + "extern int counter; extern char gbuf[64];\n" + source, name=name, seconds=seconds)


@pytest.mark.parametrize("name,way", [(n, w) for n, c in CASES.items() for w in c[3:] or WAYS])
def test_where_things_lie_and_what_a_call_can_give(programs, name, way):
    original, rebuilt_as, may, *_ = CASES[name]
    r = against(programs(way), name, rebuilt_as or original)
    assert r.kind in may, r.lines()


# (a call that cannot succeed with what it is given, what it gives back then)
IN_VAIN = {
    "no such file": ("long", "read(-1, p, 1)", "-1"), "nor to write to": ("long", "write(-2, p, 4)", "-1"), "nor to close": ("int", "close(-1)", "-1"),
    "nor a copy of it": ("int", "dup2(k, -1)", "-1"), "from before its beginning": ("long", "lseek(k, -4, 0)", "-1"),
    "no name": ("int", 'open("", 0)', "-1"), "no name to remove": ("int", 'unlink("")', "-1"), "no name to look for": ("char *", 'getenv("")', "0"),
    "a name with =": ("int", 'setenv("a=b", p, 1)', "-1"), "too much memory": ("void *", "malloc(1UL << 62)", "0"),
    "no room for a line": ("char *", "fgets(p, 0, stdin)", "0"), "a mode there is not": ("void *", 'fopen(p, "x")', "0"),
    "no such base": ("long", "strtol(p, 0, 1)", "0"),
}


@pytest.mark.parametrize("name", IN_VAIN)
def test_what_a_call_in_vain_gives_back(tmp_path, name):
    """Codex found the first: maid took it that `read(-1, p, 1)` may give back 1, and said that a C differs which takes it to fail."""
    kind, call, gives = IN_VAIN[name]
    more = f"{EXTRA} extern void *stdin; int unlink(const char *); void *fopen(const char *, const char *); char *fgets(char *, int, void *);"
    head = f"{kind} vain(int k, char *p, char *q)"
    (tmp_path / "p.c").write_text(f"{HEAD}{MORE}{more} {head} {{ return {call}; }} int main(void) {{ return 0; }}")
    subprocess.run([CC, "-march=x86-64", "-O1", "-w", "-o", str(tmp_path / "p"), str(tmp_path / "p.c")], check=True)
    b = open_binary(str(tmp_path / "p"))
    r = against(b, "vain", f"{more.removeprefix(EXTRA)} {head} {{ {kind} r = {call}; return r == ({kind}){gives} ? r : ({kind})9; }}")
    assert r.kind == MAY and "to be a value it may never be" in " ".join(r.lines()), r.lines()
    assert against(b, "vain", f"{more.removeprefix(EXTRA)} {head} {{ {kind} r = {call}; return ({kind})(1 + (long)r); }}").kind == DIFFERS


@pytest.mark.parametrize("name,args,gives", [
    ("rename", (16, 0), -1), ("rename", (16, 32), None), ("strncasecmp", (16, 32, 0), 0), ("strncasecmp", (16, 32, 1), None), ("strcasecmp", (16, 16), 0),
    ("ftruncate", (3, 1 << 63), -1), ("pwrite", (3, 16, 8, sx.mask(64)), -1), ("pwrite", (3, 16, 8, 0), None), ("kill", (sx.mask(32), 65), -1), ("kill", (sx.mask(32), 9), None),
    ("raise", (0,), None), ("access", (16, 8), -1), ("access", (16, 7), None), ("shutdown", (3, 3), -1), ("fseek", (16, 0, 5), -1), ("dup3", (4, 4, 0), -1), ("dup3", (4, 5, 0), None),
    ("epoll_create", (0,), -1), ("getcwd", (16, 0), 0), ("getcwd", (0, 0), None), ("fread", (16, 0, 9, 32), 0), ("fread", (16, 1, 9, 32), None), ("calloc", (1 << 40, 1 << 40), 0),
    ("lseek", (3, 0, 7), -1), ("lseek", (3, sx.mask(64), 1), None), ("getuid", (), None),
    ("waitpid", (5, 0, 4), -1), ("waitpid", (5, 0, 3), None), ("socket", (2, 1, sx.mask(32)), -1), ("socket", (2, 1, 0), None),
])
def test_calls_that_can_give_back_one_thing_only(name, args, gives):
    only = fills.vain(name, [*args], lambda at: None)
    assert only is None if gives is None else not (gives ^ only[0]) & only[1]


@pytest.mark.parametrize("call,rebuilt_as,kind", [
    ("putchar(k)", "putchar((unsigned char)k)", VERIFIED), ("putchar(k)", "putchar(k & 127)", DIFFERS), ("fputc(k, f)", "fputc((signed char)k, f)", VERIFIED),
    ("ungetc(k, f)", "ungetc((unsigned char)k, f)", DIFFERS), ("umask(k)", "umask(k & 0777)", VERIFIED), ("umask(k)", "umask(k & 0377)", DIFFERS),
    ("mkdir(p, k)", "mkdir(p, k & 07777)", VERIFIED), ("creat(p, k)", "creat(p, k & 0777)", DIFFERS), ("open(p, 0x41, k)", "open(p, 0x41, k & 07777)", VERIFIED),
    ("setuid(k)", "setuid((unsigned)(unsigned long)k)", VERIFIED), ("lseek(3, 0, k)", "lseek(3, 0, (char)k)", DIFFERS),
])
def test_as_much_of_an_argument_counts_as_the_call_looks_at(tmp_path, call, rebuilt_as, kind):
    """Codex found the first: putchar writes one byte, and maid said that a C differs which passes only that."""
    more = "int putchar(int); int fputc(int, void *); int ungetc(int, void *); unsigned umask(unsigned); int mkdir(const char *, unsigned);"
    more += " int creat(const char *, unsigned); int setuid(unsigned); long lseek(int, long, int);"
    head = "long gives(int k, char *p, void *f)"
    (tmp_path / "p.c").write_text(f"{HEAD}{MORE}{more} {head} {{ return (int){call}; }} int main(void) {{ return 0; }}")
    subprocess.run([CC, "-march=x86-64", "-O2", "-w", "-o", str(tmp_path / "p"), str(tmp_path / "p.c")], check=True)
    r = against(open_binary(str(tmp_path / "p")), "gives", f"{more} {head} {{ return (int){rebuilt_as}; }}")
    assert r.kind == kind, r.lines()


def test_what_maid_says_of_a_number_is_what_the_library_reads():
    """Codex found that an x is a digit to base 34 and up. Beside the C library itself, with texts and bases drawn at random."""
    libc, rng, said = ctypes.CDLL(None), random.Random(7), 0
    libc.strtol.restype, libc.strtol.argtypes = ctypes.c_long, [ctypes.c_char_p, ctypes.c_void_p, ctypes.c_int]
    for _ in range(20_000):
        text = "".join(rng.choice([" ", "\t", "+", "-", "0", "0x", "0X", "x", "1", "7", "9", "a", "f", "g", "Z", "42", "."]) for _ in range(rng.randrange(7))).encode()
        base = rng.choice([0, 2, 8, 10, 16, 33, 34, 35, 36])
        says = libcalls._reads("strtol", [0, 0, base], SimpleNamespace(text=lambda at: text))
        assert says is None or says == libc.strtol(text, None, base), (text, base)
        said += says is not None
    assert said > 15_000


def test_a_local_buffer_too_large_to_look_at_is_not_the_same(tmp_path):
    """Codex found this: only the first 65,536 bytes that write is given were compared, and the rest taken as the same."""
    text = "long big(int fd) {{ char b[66000]; memset(b, 0, 33000); memset(b + 33000, 0, 33000); b[65999] = {}; return write(fd, b, 66000); }}"
    (tmp_path / "p.c").write_text(f"{HEAD}{MORE}{text.format(1)} int main(void) {{ return 0; }}")
    subprocess.run([CC, "-march=x86-64", "-O1", "-w", "-fno-stack-protector", "-fno-stack-clash-protection", "-o", str(tmp_path / "p"), str(tmp_path / "p.c")], check=True)
    r = against(open_binary(str(tmp_path / "p")), "big", text.format(2), 40)
    assert r.kind == AGREES and "passes write the address of a local variable" in r.why_not, r.lines()


@pytest.mark.parametrize("call,rebuilt_as,args,kind", [
    ("__isoc23_strtol(s, 0, 0)", "strtol(s, 0, 0)", "", AGREES),
    ("__isoc23_strtol(s, 0, 0)", "__isoc23_strtol(s, 0, 0)", "", VERIFIED),
    ("__isoc23_strtol(s, 0, 10)", "strtol(s, 0, 10)", "", VERIFIED),
    ("__isoc23_strtoul(s, 0, 2)", "strtoul(s, 0, 2)", "", AGREES),
    ("strtol(s, 0, k)", "__isoc23_strtol(s, 0, k)", ", int k", AGREES),
    ("__isoc23_strtoimax(s, 0, 10)", "strtol(s, 0, 10)", "", VERIFIED),
])
def test_strtol_of_c23_reads_binary_numbers(tmp_path, call, rebuilt_as, args, kind):
    """Codex found this: programs built with a newer C library call a strtol that reads 0b10 as 2 when the base is 0 or 2."""
    more = f"{EXTRA} long __isoc23_strtol(const char *, char **, int); unsigned long __isoc23_strtoul(const char *, char **, int); long __isoc23_strtoimax(const char *, char **, int);"
    (tmp_path / "p.c").write_text(f"{HEAD}{MORE}{more} long num(const char *s{args}) {{ return {call}; }} int main(void) {{ return 0; }}")
    subprocess.run([CC, "-march=x86-64", "-O2", "-w", "-o", str(tmp_path / "p"), str(tmp_path / "p.c")], check=True)
    r = against(open_binary(str(tmp_path / "p")), "num", f"{more.removeprefix(EXTRA)} long num(const char *s{args}) {{ return {rebuilt_as}; }}")
    assert r.kind == kind and ("reads 0b10 as 2" in " ".join(r.why_not)) is (kind == AGREES), r.lines()


def test_the_rest_of_a_pointer_does_not_hold_on_to_its_block(tmp_path):
    """Found by compare_fuzz_calls.py: gcc -Os puts 0xff into al, over a pointer that nobody needs any more, and leaves out what stores to its block."""
    text = "long keeps(char *p) { char v = p[0]; char *r = malloc(16); if (!r) return -1; r[0] = v; r[1] = 0; return v; }"
    (tmp_path / "p.c").write_text(f"{HEAD}{MORE}__attribute__((noinline)) {text} int main(void) {{ return 0; }}")
    subprocess.run([CC, "-march=x86-64", "-Os", "-w", "-o", str(tmp_path / "p"), str(tmp_path / "p.c")], check=True)
    b = open_binary(str(tmp_path / "p"))
    r = against(b, "keeps", text)
    assert r.kind == (VERIFIED if "malloc" in b.imports else MAY), r.lines()  # gcc 15 leaves out the call too


@pytest.mark.parametrize("says", ["__builtin_LINE() > 3", "__builtin_FILE()[0]", "__builtin_constant_p(x * 0)", "__builtin_object_size(&x, 0)"])
def test_what_only_a_compiler_can_say_is_refused(programs, says):
    with pytest.raises(rebuilt.Rejected, match="another compiler"):
        against(programs(G0), "own_high", f"int own_high(int x) {{ return {says} ? 1 : 2; }}")


def test_a_number_that_errno_would_tell_apart(programs, tmp_path):
    """-fno-math-errno is how maid compiles, and says nothing of the program."""
    e = "(*__errno_location())"
    text = f"double root(double x, int *e) {{ {e} = 0; double r = __builtin_sqrt(x); *e = {e}; return r; }}"
    (tmp_path / "p.c").write_text(HEAD + MORE + text + "int main(void) { return 0; }")
    subprocess.run([CC, "-march=x86-64", "-O2", "-fno-math-errno", "-w", "-o", str(tmp_path / "p"), str(tmp_path / "p.c"), "-lm"], check=True)
    r = against(open_binary(str(tmp_path / "p")), "root", text)
    assert r.kind == AGREES, r.lines()


@pytest.mark.parametrize("k", range(12))
def test_an_input_means_the_same_wherever_the_program_lies(programs, k):
    """maid puts the program somewhere else for every reconstruction, and an input that shows a difference may be about its data."""
    b = programs(G0)
    r = against(b, "counts", f"int counts(void) {{ return counter == {70000 + k}; }}")
    assert r.kind == DIFFERS and not r.difference.undefined, r.lines()


@pytest.mark.parametrize("source,wide", [
    ("void f(long double *p) { }", 16),
    ("typedef long double ld; void f(ld const *p) { }", 16),
    ("typedef long double ld; struct s { ld v; };", 16),
    ("union u { int a[64]; long double z; };", 16),
    ("typedef __int128 big; typedef big bigger; long f(bigger *p) { return *p; }", 16),
    ("long f(long unsigned x) { __int128 *p, y; return 0; }", 16),
    ("long f(double long y) { double long a, *p; return 0; }", 16),
    ("struct s { struct { int k; unsigned __int128 v; } in; };", 16),
    ("typedef float v4 __attribute__((vector_size(16))); float f(v4 *p) { return (*p)[0]; }", 16),
    ("typedef int ti __attribute__((mode(TI))); int f(ti *p) { return *p; }", 16),
    ("long double f(long double x) { return x * 2; }", 0),
    ("typedef long double ld; ld f(ld x) { ld y = x; return y; }", 0),
    ("unsigned long f(unsigned long a, unsigned long b) { return (unsigned __int128)a * b >> 64; }", 0),
    ("double f(double *p) { return *p; }", 0),
    ("struct __attribute__((packed)) s { long a; int b; }; int f(struct s *p) { __int128 v = p->a; return v; }", 0),
    ('char *f(void) { return "long double *p;"; }', 0),
])
def test_types_that_ask_for_more_than_eight(source, wide):
    assert rebuilt._wide(source) == wide


@pytest.mark.parametrize("types", [
    "typedef int Z[0]; struct S { Z a[1L << 40]; char c; long d; };",
    "typedef struct {} E; typedef E Z[4]; struct S { Z a[1L << 40]; char c; long d; };",
    "struct S { char c; long d; struct { char x[4000]; int y; } z; }; extern struct S *s0; " + "".join(f"extern struct {{ char a; char T[4090]; short b{i}; }} *g{i};" for i in range(2000)),
])
def test_structs_that_would_take_for_ever(programs, types):
    t = time.monotonic()
    r = against(programs(G0), "own_high", types + "int own_high(void) { struct S v; char *q = (char *)&v; return 2; }", 4)
    assert r.kind == DIFFERS and time.monotonic() - t < 20, r.lines()


def test_the_gaps_of_a_struct():
    obj, _ = rebuilt.compile_c("struct S { char a; int b; }; struct S g; struct T { long x : 3; long y : 60; } h; struct { char p[3]; } i;")
    from elftools.elf.elffile import ELFFile
    import io
    # gaps at 1, 2, 3 and fields at 0, 4, 5, 6, 7
    assert rebuilt._gaps(ELFFile(io.BytesIO(obj))) == {f - g for g in (1, 2, 3) for f in (0, 4, 5, 6, 7)}


@pytest.mark.parametrize("cc", ["gcc", "clang"])
def test_a_program_built_to_stop_itself_is_followed(tmp_path, cc):
    """clang writes ud1 there, and gcc ud2."""
    if not shutil.which(cc):
        pytest.skip(f"needs {cc}")
    (tmp_path / "p.c").write_text("int twice(int a) { return a * 2; } int main(void) { return 0; }")
    stop = ["-fsanitize-trap=all"] if cc == "clang" else ["-fsanitize-undefined-trap-on-error"]
    subprocess.run([cc, "-march=x86-64", "-O1", "-fsanitize=undefined", *stop, "-o", str(tmp_path / "p"), str(tmp_path / "p.c")], check=True)
    b = open_binary(str(tmp_path / "p"))
    r = against(b, "twice", "int twice(int a) { return a * 2; }")
    assert r.kind == VERIFIED and r.crashes, r.lines()


def test_no_meaning_where_gcc_does_not_see_it(tmp_path):
    """gcc makes `a - 2 < b` into `a - 1 <= b` before it looks for an int that goes past its end, so clang is asked too."""
    if not shutil.which("clang"):
        pytest.skip("needs clang")
    (tmp_path / "p.c").write_text("int early(int a, int b, int c) { if (a - 2 < b) return 1; return 5; } int main(void) { return 0; }")
    subprocess.run([CC, "-march=x86-64", "-O2", "-fwrapv", "-w", "-o", str(tmp_path / "p"), str(tmp_path / "p.c")], check=True)
    b = open_binary(str(tmp_path / "p"))
    r = against(b, "early", "int early(int a, int b, int c) { if (a - 2 < b) return 1; return c + 1 > c ? 5 : 6; }")
    assert r.kind == MAY and r.difference.undefined, r.lines()
    r = against(b, "early", "int early(int a, int b, int c) { if (a - 2 < b) return 1; return c + 1 > c ? 5 + (b == 9) : 6; }")
    assert r.kind == DIFFERS and not r.difference.undefined, r.lines()
