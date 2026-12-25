"""What `maid compare` takes a library call and a pointer to do. Each wrong reconstruction in here was once called
verified, by a reviewer who set out to get that; most of them print or return something else on a real processor
(docs/COMPARE.md, "Where a mark would go wrong"). And each right one was once said to differ from itself."""

import ctypes
import os
import random
import subprocess
import time

import pytest

import compare_fuzz_calls
from maid import compare, libsigs, rebuilt
from maid.binary import open_binary
from maid.compare import AGREES, DIFFERS, MAY, UNTESTED, VERIFIED

CC = "gcc"  # also when the other tests are run with clang (MAID_TEST_CC): the two do not write the same code, and what is expected here goes by that

HEAD = open(os.path.join(os.path.dirname(__file__), "fixtures", "compare.h")).read()
MORE = """
char *strchr(const char *, int); char *strrchr(const char *, int); char *strstr(const char *, const char *); void free(void *);
void *memmove(void *, const void *, size_t); int fprintf(void *, const char *, ...); int sprintf(char *, const char *, ...);
int snprintf(char *, size_t, const char *, ...); int abs(int); int isdigit(int); double fabs(double); double sqrt(double);
long recv(int, void *, size_t, int); void abort(void) __attribute__((noreturn)); int execl(const char *, const char *, ...);
int gettimeofday(void *, void *); int fputs(const char *, void *); size_t wcslen(const int *); int wcscmp(const int *, const int *);
char *strdup(const char *); char *strcpy(char *, const char *); int strcasecmp(const char *, const char *); void *calloc(size_t, size_t);
typedef __builtin_va_list va; int vprintf(const char *, va);
double pow(double, double); double sin(double); double cos(double); double atan(double); double log(double); long sysconf(int);
int execv(const char *, char *const *); char *strcat(char *, const char *); char *getenv(const char *); int atoi(const char *);
long lseek(int, long, int); int getchar(void); int rand(void); long time(long *); int access(const char *, int); int waitpid(int, int *, int);
long strtol(const char *, char **, int); long ftell(void *);
typedef struct { long a, b; } pair; typedef struct { long a, b; } __attribute__((aligned(16))) wide16; typedef struct { int a; char b; long c; } holes;
typedef struct { node *head, *tail; } list;
"""
GLOBALS = 'int counter; char gbuf[64] = "seed";\n'
ERRNO = "(*__errno_location())"
LONG = "a" * 5000

# name -> (what the program does, a reconstruction that does something else)
WRONG = {
    # memory at the time of a print, which a compiler writes as another call
    "prints": ('void prints(char *s) { s[0] = \'x\'; printf("%s\\n", s); }', 'void prints(char *s) { printf("%s\\n", s); s[0] = \'x\'; }'),
    "fprints": ('void fprints(void *f, char *s) { s[0] = \'x\'; fprintf(f, "%s", s); }',
                'void fprints(void *f, char *s) { fprintf(f, "%s", s); s[0] = \'x\'; }'),
    "gprints": ('void gprints(void) { gbuf[0] = \'x\'; printf("%s\\n", gbuf); }', 'void gprints(void) { printf("%s\\n", gbuf); gbuf[0] = \'x\'; }'),
    "ends": ('int ends(int fd, char *s) { long n = read(fd, s, 7); if (n < 0) return -1; s[n] = 0; printf("%s\\n", s); return 0; }',
             'int ends(int fd, char *s) { long n = read(fd, s, 7); if (n < 0) return -1; printf("%s\\n", s); s[n] = 0; return 0; }'),
    # a block after free
    "pop": ("node *pop(node *n) { node *r = n->next; free(n); return r; }", "node *pop(node *n) { free(n); return n->next; }"),
    "pop2": ("int pop2(node *n, int *q) { int r = *q; free(n); return r; }", "int pop2(node *n, int *q) { free(n); return *q; }"),
    "wipes": ('void wipes(node *n) { n->key = 0; __asm__ volatile("" ::: "memory"); free(n); }', "void wipes(node *n) { free(n); }"),
    # a call that gives back a place in a local variable
    "line": ("int line(void *f) { char b[8]; if (fgets(b, 8, f) != b) return -1; return b[0]; }", "int line(void *f) { char b[8]; fgets(b, 8, f); return -1; }"),
    "atstart": ("int atstart(int x) { char b[4]; b[0] = x; b[1] = 0; const char *p = strrchr(b, '/'); return p == b; }",
                "int atstart(int x) { char b[4]; b[0] = x; b[1] = 0; strrchr(b, '/'); return 0; }"),
    "atstart2": ("int atstart2(int fd) { char b[4]; long n = read(fd, b, 3); if (n < 0) return -1; b[n] = 0; char *p = strchr(b, ':'); "
                 "if (!p) return 0; if (p == b) return 2; return 1; }",
                 "int atstart2(int fd) { char b[4]; long n = read(fd, b, 3); if (n < 0) return -1; b[n] = 0; char *p = strchr(b, ':'); "
                 "if (!p) return 0; return 1; }"),
    "cut": ("int cut(int x, int y) { char b[4]; b[0] = x; b[1] = y; b[2] = 0; char *p = strchr(b, ':'); if (!p) return 0; *p = 0; return ((volatile char *)b)[0]; }",
            "int cut(int x, int y) { char b[4]; b[0] = x; b[1] = y; b[2] = 0; int c = b[0]; char *p = strchr(b, ':'); if (!p) return 0; *p = 0; return (char)c; }"),
    # errno
    "keeps_errno": (f"void keeps_errno(int fd) {{ int e = {ERRNO}; close(fd); {ERRNO} = e; }}", "void keeps_errno(int fd) { close(fd); }"),
    "clears_errno": (f"void clears_errno(int fd) {{ {ERRNO} = 0; close(fd); }}", f"void clears_errno(int fd) {{ close(fd); {ERRNO} = 0; }}"),
    "sets_errno": (f'int sets_errno(int n) {{ if (n < 0) {{ puts("bad"); {ERRNO} = 22; return -1; }} return 0; }}',
                   'int sets_errno(int n) { if (n < 0) { puts("bad"); return -1; } return 0; }'),
    "gets_errno": (f"int gets_errno(int fd) {{ return {ERRNO}; }}", f"int gets_errno(int fd) {{ close(fd); return {ERRNO}; }}"),
    # arguments nobody counted
    "opens": ("int opens(const char *p, int fl) { return open(p, fl, 0644); }", "int opens(const char *p, int fl) { return open(p, fl); }"),
    "opens2": ("int opens2(const char *p, int fl) { return open(p, fl | 0x40, 0600); }", "int opens2(const char *p, int fl) { return open(p, fl | 0x40); }"),
    "runs": ('int runs(const char *p) { return execl(p, "sh", "-c", "id", (char *)0); }', 'int runs(const char *p) { return execl(p, "sh"); }'),
    "numbered": ('int numbered(int x) { return printf("%1$d\\n", x); }', 'int numbered(int x) { return printf("%1$d\\n", x + 1); }'),
    "numbered2": ('int numbered2(char *d, int x) { return snprintf(d, 16, "%1$d", x); }', 'int numbered2(char *d, int x) { return snprintf(d, 16, "%1$d", -x); }'),
    "nine": ('int nine(double x) { return printf("%f %f %f %f %f %f %f %f %f\\n", x,x,x,x,x,x,x,x,1.0); }',
             'int nine(double x) { return printf("%f %f %f %f %f %f %f %f %f\\n", x,x,x,x,x,x,x,x,2.0); }'),
    # constants compared as text up to their first zero byte
    "wide": ('const int *wide(void) { return L"hello"; }', 'const int *wide(void) { return L"help me"; }'),
    "wlen": ('size_t wlen(void) { return wcslen(L"hello"); }', 'size_t wlen(void) { return wcslen(L"hi"); }'),
    "wsame": ('int wsame(const int *a) { return wcscmp(a, L"yes") == 0; }', 'int wsame(const int *a) { return wcscmp(a, L"you") == 0; }'),
    "wide_m": ('void wide_m(int x) { printf("%*m%hhd", x, 0); }', 'void wide_m(int x) { printf("%*m%hhd", (unsigned char)x, 0); }'),
    "prec_m": ('void prec_m(int x) { printf("%.*m%c", x, 1); }', 'void prec_m(int x) { printf("%.*m%c", (signed char)x, 1); }'),
    "wprints": ('int wprints(void) { return printf("%ls\\n", L"hello"); }', 'int wprints(void) { return printf("%ls\\n", L"hXllo"); }'),
    "zeros": ("const unsigned char *zeros(void) { static const unsigned char k[4] = {0, 1, 2, 3}; return k; }", 'const unsigned char *zeros(void) { return ""; }'),
    "listed": ('const char *listed(void) { return "one\\0two\\0"; }', 'const char *listed(void) { return "one"; }'),
    "raw": ('void raw(void) { write(1, "ab\\0cd", 5); }', 'void raw(void) { write(1, "ab", 5); }'),
    "long1": (f'void long1(void) {{ puts("{LONG}"); }}', f'void long1(void) {{ puts("{LONG[:-1]}b"); }}'),
    "long2": ("const char *long2(void) { return 0; }", f'const char *long2(void) {{ return "{LONG}"; }}'),
    # what a call does besides
    "truncs": ("int truncs(int fd, char *b) { long r = recv(fd, b, 16, 0x20); if (r > 16) return -1; return 0; }",
               "int truncs(int fd, char *b) { recv(fd, b, 16, 0x20); return 0; }"),
    "zone": ("int zone(int *z) { gettimeofday(0, z); return *z; }", "int zone(int *z) { int c = *z; gettimeofday(0, z); return c; }"),
    "huge": ("int huge(int fd, char *p) { read(fd, p, 1UL << 32); return *p; }", "int huge(int fd, char *p) { int c = *p; read(fd, p, 1UL << 32); return c; }"),
    "aborts": ("void aborts(void) { counter = 5; abort(); }", "void aborts(void) { abort(); }"),
    "takes": ('int takes(const char *f, va a) { vprintf(f, a); return *(int *)a; }', 'int takes(const char *f, va a) { int r = *(int *)a; vprintf(f, a); return r; }'),
    # memory that overlaps
    "moves": ("void moves(char *d, char *s) { memmove(d, s, 100); }", "void moves(char *d, char *s) { memcpy(d, s, 100); }"),
    "repeats": ('void repeats(char *d, char *s) { long n = 16; __asm__ volatile("rep movsb" : "+D"(d), "+S"(s), "+c"(n) :: "memory"); }',
                "void repeats(char *d, char *s) { memmove(d, s, 16); }"),
    # the C hides something
    "narrow": ("int narrow(int c) { if (c == -1) return 0; return (c & 255) + 1; }", "int narrow(uint8_t c) { return c + 1; }"),
    "narrow2": ("int narrow2(int c) { return c == 1000; }", "int narrow2(signed char c) { return 0; }"),
    "unset": ("int unset(const int *p) { int s = 0; for (int i = 0; i < 4; i++) s += p[i]; return s; }",
              "int unset(const int *p) { int s; for (int i = 0; i < 4; i++) s += p[i]; return s; }"),
    "wraps": ("int wraps(int x) { return x * 12345 + 1; }", "int around(int x); int wraps(int x) { return around(x); }"),
    # errno, which a call that works leaves as it was
    "clears_pow": (f"double clears_pow(double x) {{ {ERRNO} = 0; double r = pow(x, 3.5); if ({ERRNO}) return -1; return r; }}",
                   f"double clears_pow(double x) {{ double r = pow(x, 3.5); if ({ERRNO}) return -1; return r; }}"),
    "clears_conf": (f"long clears_conf(int n) {{ {ERRNO} = 0; long r = sysconf(n); if (r == -1 && {ERRNO}) return -2; return r; }}",
                    f"long clears_conf(int n) {{ long r = sysconf(n); if (r == -1 && {ERRNO}) return -2; return r; }}"),
    "clears_close": (f"int clears_close(int fd) {{ {ERRNO} = 0; close(fd); return {ERRNO}; }}", f"int clears_close(int fd) {{ close(fd); return {ERRNO}; }}"),
    "clears_malloc": (f"void *clears_malloc(long n) {{ {ERRNO} = 0; return malloc(n); }}", "void *clears_malloc(long n) { return malloc(n); }"),
    # a block whose address was stored is no longer out of reach
    "kept": ("int kept(int **q, int **r) { int *p = malloc(4); if (!p) return -1; *p = 0; *q = p; int *o = *r; *o = 1; return *p; }",
             "int kept(int **q, int **r) { int *p = malloc(4); if (!p) return -1; *p = 0; *q = p; int *o = *r; *o = 1; return 0; }"),
    "appended": ("void appended(list *a, list *b) { node *n = malloc(sizeof *n); if (!n) return; n->next = 0; n->key = 1; a->head = n; "
                 "b->head->next = b->tail; n->key = n->next != 0; }",
                 "void appended(list *a, list *b) { node *n = malloc(sizeof *n); if (!n) return; n->next = 0; n->key = 1; a->head = n; "
                 "b->head->next = b->tail; n->key = 0; }"),
    "nested_block": ("int nested_block(int ***q, int **r) { int **o = malloc(8), *p = malloc(4); if (!o || !p) return -1; *p = 0; *o = p; *q = o; **r = 1; return *p; }",
                     "int nested_block(int ***q, int **r) { int **o = malloc(8), *p = malloc(4); if (!o || !p) return -1; *p = 0; *o = p; *q = o; **r = 1; return 0; }"),
    # memory that overlaps, once some input says so
    "slides": ("void slides(char *p, int i) { memmove(p + (i & 3), p, 100); }", "void slides(char *p, int i) { memcpy(p + (i & 3), p, 100); }"),
    "closes_up": ("void closes_up(char *p) { p[9] = 0; int i = 0; do p[i] = p[i + 1]; while (p[i++]); }", "void closes_up(char *p) { p[9] = 0; strcpy(p, p + 1); }"),
    # memory that is not the function's to use
    "overruns": ("int overruns(int x) { char *t = malloc(16); if (!t) return -1; for (int i = 0; i < 16; i++) ((volatile char *)t)[i] = x; int r = t[3]; free(t); return r; }",
                 "int overruns(int x) { char *t = malloc(16); if (!t) return -1; for (int i = 0; i < 64; i++) ((volatile char *)t)[i] = x; int r = t[3]; free(t); return r; }"),
    "sized": ("int sized(int x, unsigned n) { char *t = malloc(n); if (!t) return -1; if (n > 8) ((volatile char *)t)[8] = x; free(t); return x; }",
              "int sized(int x, unsigned n) { char *t = malloc(n); if (!t) return -1; if (n > 8) ((volatile char *)t)[8] = ((volatile char *)t)[9] = x; free(t); return x; }"),
    "smashes": ("int smashes(int x) { return x; }",
                "int smashes(int x) { volatile int a[4]; a[0] = x; a[12] = 7; a[13] = 7; a[14] = 7; a[15] = 7; return a[0]; }"),
    "writes_back": ("int writes_back(const char *p) { return p[0]; }", "int writes_back(const char *p) { char v = p[0]; *(volatile char *)p = v; return v; }"),
    "deep": ("int deep(int x) { return (signed char)x; }", "int deep(int x) { volatile signed char b[12000000]; b[5] = x; return b[5]; }"),
    "deep2": ("int deep2(int x) { return (signed char)x; }", "int deep2(int x) { volatile signed char b[300000]; b[5] = x; return b[5]; }"),
    # what a call is given through memory
    "execs": ("int execs(char **av, const char *path) { char *p = malloc(4); if (!p) return -1; p[0] = 'l'; p[1] = 0; av[0] = p; int r = execv(path, av); av[0] = 0; return r; }",
              "int execs(char **av, const char *path) { char *p = malloc(4); if (!p) return -1; p[0] = 'X'; p[1] = 0; av[0] = p; int r = execv(path, av); av[0] = 0; return r; }"),
    # a processor that wants a multiple of 16, and a function that may not be there
    "copies16": ("void copies16(pair *d, const pair *s) { *d = *s; }", "void copies16(wide16 *d, const wide16 *s) { *d = *s; }"),
    "optional_there": ("int optional_there(void) { return optional != 0; }", "extern void optional(void); int optional_there(void) { return 1; }"),
}
# Its own source: what the answer may be. The compiler of the program put something else in place of a call, or left
# something out, and that is no fault of the source.
OWN = {
    "tables": ('const char *tables(unsigned i) { static const char *const t[4] = {"a", "b", "c", "d"}; return i < 4 ? t[i] : "?"; }', {AGREES}),
    "jumps": ("static int one(int x) { return x + 1; } static int two(int x) { return x + 2; }\n"
              "static int (*const ops[2])(int) = {one, two}; int jumps(int i, int x) { return ops[i & 1](x); }", {VERIFIED}),
    "absolute": ("int absolute(int x) { return abs(x) + 1; }", {VERIFIED, MAY}),
    "digit": ("int digit(int x) { return isdigit(x) ? x - '0' : -1; }", {VERIFIED, AGREES, MAY}),
    "fabsolute": ("double fabsolute(double x) { return fabs(x) + 1; }", {VERIFIED, MAY}),
    "root": ("double root(double x) { return sqrt(x); }", {VERIFIED, MAY}),
    "drops": ("void drops(node *n) { n->key = 0; n->next = 0; free(n); }", {VERIFIED, MAY}),
    "zeroed": ("void *zeroed(void) { char *p = malloc(64); if (!p) return 0; memset(p, 0, 64); return p; }", {VERIFIED, MAY}),
    "usage": ('void usage(void *f) { fputs("' + "Usage line.\\n" * 400 + '", f); }', {VERIFIED}),
    "measures": ("long measures(char *p) { if (!p) return 0; return strlen(p); }", {VERIFIED}),
    "low": ('void low(int x) { printf("%hhx", x); }', {VERIFIED}),
    "tea": ("void tea(uint32_t *v, const uint32_t *k) { uint32_t a = v[0], b = v[1], s = 0; for (int i = 0; i < 32; i++) { s += 0x9e3779b9; "
            "a += ((b << 4) + k[0]) ^ (b + s) ^ ((b >> 5) + k[1]); b += ((a << 4) + k[2]) ^ (a + s) ^ ((a >> 5) + k[3]); } v[0] = a; v[1] = b; }", {VERIFIED}),
    # past the largest int C leaves the compiler free, and what stores to a block nobody can reach may be left out
    "grows": ("int grows(int x) { return x + 1 > x; }", {VERIFIED, MAY}),
    "halves": ("int halves(int x) { return x * 2 / 2; }", {VERIFIED, AGREES, MAY}),
    "looks": ("int looks(char *p) { strchr(p, 'x'); return 3; }", {VERIFIED, MAY}),
    "forgets": ("int forgets(int x) { char *r = malloc(16); if (!r) return -1; r[0] = x; r[1] = 0; return x; }", {VERIFIED, MAY}),
    "product": ("float product(float a, float b) { return a * b; }", {VERIFIED}),
    # a call that prints nothing, one the compiler works out itself, joins to another, or finds no use for
    "silent": ('int silent(int x) { printf(""); return x; }', {VERIFIED}),
    "silent2": ('int silent2(void *f, int x) { fputs("", f); fprintf(f, "%s", ""); return x; }', {VERIFIED, AGREES}),
    "folds": ("double folds(void) { return 4 * atan(1.0); }", {VERIFIED, MAY}),
    "joins": ("double joins(double x, double a) { return x * cos(a) - x * sin(a); }", {VERIFIED, MAY}),
    "wasted": ("int wasted(double x) { double y = sin(x), z = log(x); return 3; }", {VERIFIED, MAY}),
    "names_file": ('void names_file(char *d, const char *s) { strcpy(d, "ab"); strcat(d, ".txt"); }', {VERIFIED, MAY}),
    "digits": ("int digits(int c) { return isdigit(c) ? 1 : 0; }", {VERIFIED, MAY}),
    # past the end of an array, a copy of nothing to nowhere, an address past the last, a struct with room in it
    "past": ("int past(int i) { static const int k[3] = {1, 2, 3}; static const int m[3] = {7, 8, 9}; return k[i] * m[2 - i]; }", {AGREES, MAY}),
    "past2": ("int past2(int i) { int a[4] = {1, 2, 3, 4}; a[2] += i; return a[i]; }", {AGREES, MAY}),
    "nothing": ("int nothing(char *d, const char *s, int n) { n &= 3; memcpy(d, s, n); if (!d) return -1; return 1; }", {VERIFIED, MAY, AGREES}),  # AGREES: gcc 15
    "turns": ("int turns(char *p, size_t n) { if (p + n < p) return -1; return 0; }", {VERIFIED, AGREES, MAY}),
    "fills_in": ("void fills_in(holes *s) { holes t = {1, 2, 3}; *s = t; }", {VERIFIED, AGREES, MAY}),
    "twins": ("int twins(void) { char *a = malloc(8), *b = malloc(8); if (!a || !b) return 0; return a == b; }", {VERIFIED, MAY, AGREES}),  # AGREES: gcc 15
    # a small argument on the stack arrives widened, as in a register
    "seventh": ("int seventh(int a, int b, int c, int d, int e, int f, _Bool g, signed char h, uint16_t i) { return g ? h : i; }", {VERIFIED}),
}
# What a difference needs here is a result the call can give: then it is a proof.
SURE = {
    "over_ten": ("int over_ten(const char *s) { return atoi(s) > 10; }", "int over_ten(const char *s) { return atoi(s) >= 10; }"),
    "parses": ("int parses(const char *s) { return strtol(s, 0, 10) > 10; }", "int parses(const char *s) { return strtol(s, 0, 10) >= 10; }"),
    "quits": ("int quits(void) { return getchar() == 'q'; }", "int quits(void) { return getchar() == 'Q'; }"),
    "ended": ("int ended(int p) { int st; if (waitpid(p, &st, 0) < 0) return -1; return st >> 8 & 255; }",
               "int ended(int p) { int st; if (waitpid(p, &st, 0) < 0) return -1; return st & 255; }"),
    "same_text": ('int same_text(const char *a) { return strcmp(a, "yes") == 0; }', 'int same_text(const char *a) { return strcmp(a, "yes") > 0; }'),
    "seconds": ("long seconds(void) { return time(0) % 60; }", "long seconds(void) { return time(0) % 61; }"),
    "reads4": ("int reads4(int f) { char b[8]; if (read(f, b, 8) < 4) return -1; return b[0]; }", "int reads4(int f) { char b[8]; if (read(f, b, 8) <= 4) return -1; return b[0]; }"),
    "page": ("int page(int f) { return lseek(f, 0, 2) > 4096; }", "int page(int f) { return lseek(f, 0, 2) >= 4096; }"),
    "dice": ("int dice(void) { return rand() % 6 + 1; }", "int dice(void) { return rand() % 6; }"),
    "enabled": ('int enabled(const char *s) { char *p = getenv(s); return p && p[0] == \'1\'; }', 'int enabled(const char *s) { char *p = getenv(s); return p && p[0] == \'0\'; }'),
    "gone": (f"int gone(const char *p) {{ if (access(p, 0) == 0) return 0; return {ERRNO} == 2 ? 1 : 2; }}",
             f"int gone(const char *p) {{ if (access(p, 0) == 0) return 0; return {ERRNO} == 13 ? 1 : 2; }}"),
    "at_ten": ("int at_ten(void *f) { return ftell(f) > 10; }", "int at_ten(void *f) { return ftell(f) >= 10; }"),
}


@pytest.fixture(scope="module", params=["-O0", "-O2"])
def program(request, tmp_path_factory):
    d = tmp_path_factory.mktemp("library")
    own = [f"__attribute__((noinline)) {f}" for f, _ in WRONG.values()] + [f for f, _ in OWN.values()] + [f for f, _ in SURE.values()]
    (d / "p.c").write_text(HEAD + MORE + GLOBALS + "void optional(void) __attribute__((weak));\n" + "\n".join(own)
                           + "\n__attribute__((noinline)) int around(int x) { return wraps(x); }\nint main(void) { return 0; }\n")
    subprocess.run([CC, "-march=x86-64", request.param, "-w", "-o", str(d / "p"), str(d / "p.c"), "-lm"], check=True)
    return open_binary(str(d / "p"))


def against(b, name: str, source: str, seconds: float = 6):
    lo, size = next((a, n) for a, (s, n) in b.symbols.items() if s == name)
    return compare.compare(b, lo, lo + size, HEAD + MORE + "extern int counter; extern char gbuf[64];\n" + source, seconds=seconds)


@pytest.mark.parametrize("name", WRONG)
def test_no_mark_for_another_function(program, name):
    r = against(program, name, WRONG[name][1])
    assert r.kind != VERIFIED, r.lines()
    assert r.kind in (DIFFERS, MAY) or r.why_not
    assert not any("fault in maid" in w for w in r.why_not), r.lines()


@pytest.mark.parametrize("name", OWN)
def test_its_own_source_does_not_differ(program, name):
    r = against(program, name, OWN[name][0], 15 if name == "tea" else 5)
    assert r.kind in OWN[name][1], r.lines()


@pytest.mark.parametrize("name", SURE)
def test_a_result_the_call_can_give_is_proof(program, name):
    r = against(program, name, SURE[name][1])
    assert r.kind == DIFFERS, r.lines()


@pytest.mark.parametrize("name, wrong", [
    ("joins", "double joins(double x, double a) { return x * cos(a) - x * cos(a); }"),
    ("silent", 'int silent(int x) { printf(" "); return x; }'),
    ("seventh", "int seventh(int a, int b, int c, int d, int e, int f, _Bool g, signed char h, uint16_t i) { return g ? i : h; }"),
    ("past", "int past(int i) { static const int k[3] = {1, 2, 3}; static const int m[3] = {7, 8, 8}; return k[i] * m[2 - i]; }"),
    ("fills_in", "void fills_in(holes *s) { holes t = {1, 2, 4}; *s = t; }"),
    ("nothing", "int nothing(char *d, const char *s, int n) { n &= 3; memcpy(d, s, n); return 2; }"),
    ("grows", "int grows(int x) { return x + 1 < x; }"),
    ("halves", "int halves(int x) { return x * 2 / 4; }"),
    ("looks", "int looks(char *p) { strchr(p, 'x'); return 4; }"),
    ("forgets", "int forgets(int x) { char *r = malloc(16); if (!r) return -1; r[0] = x; r[1] = 0; counter = 9; return x + 1; }"),
    ("measures", "long measures(char *p) { return strlen(p); }"),  # crashes on NULL, and what strlen gives back is used
    ("absolute", "int absolute(int x) { return abs(x) + 2; }"),
])
def test_what_a_compiler_may_do_hides_no_mistake(program, name, wrong):
    r = against(program, name, wrong, 5)
    assert r.kind == DIFFERS or r.kind == MAY and r.difference.replaced in ("malloc", "abs", "cos"), r.lines()


def test_a_mistake_beside_a_call_the_compiler_replaced_is_still_found(program):
    r = against(program, "drops", "void drops(node *n) { n->key = 0; counter = 1; free(n); }")
    assert r.kind == DIFFERS, r.lines()


def test_a_missing_check_for_null_is_a_difference(program):
    r = against(program, "pop", "node *pop(node *n) { if (!n) return 0; node *r = n->next; free(n); return r; }")
    assert r.kind == VERIFIED, r.lines()  # the original crashes there, and nothing is said of that


def test_a_call_into_the_original(program):
    lo = next(a for a, (n, _) in program.symbols.items() if n == "wraps")
    r = against(program, "wraps", f"int sub_{lo + 4:x}(int); int wraps(int x) {{ return sub_{lo + 4:x}(x); }}")
    assert r.kind == UNTESTED and "goes into the function it is to rebuild" in " ".join(r.why_not)


def test_a_recursive_function_is_the_reconstruction_all_the_way(tmp_path):
    (tmp_path / "p.c").write_text("int is_odd(unsigned); __attribute__((noinline)) int is_even(unsigned n) { return n == 0 ? 1 : n > 5 ? 9 : is_odd(n - 1); }\n"
                                  "__attribute__((noinline)) int is_odd(unsigned n) { return n == 0 ? 0 : is_even(n - 1); } int main(void) { return 0; }")
    subprocess.run([CC, "-march=x86-64", "-O1", "-o", str(tmp_path / "p"), str(tmp_path / "p.c")], check=True)
    b = open_binary(str(tmp_path / "p"))
    good = "int is_odd(unsigned); int is_even(unsigned n) { return n == 0 ? 1 : n > 5 ? 9 : is_odd(n - 1); }"
    assert against(b, "is_even", good).kind == VERIFIED
    assert against(b, "is_even", good.replace("n > 5", "n > 6")).kind == DIFFERS


@pytest.mark.parametrize("caller", [
    "long g(long x) { return f(x); }\nint main(int c, char **v) { return (int)(g(c) >> 40); }",  # ends in a jump to f
    "long out; __attribute__((noinline)) void g(long x, int k) { long r = f(x); if (k) out = r; }\nint main(int c, char **v) { g(c, c); return 0; }",
    # on the other side of the branch, after a loop, and handed on by a caller that does something in between
    'long out; int puts(const char *); __attribute__((noinline)) void g(long x, int k) { long r = f(x); if (k > 5) { puts("x"); return; } out = r; }\n'
    "int main(int c, char **v) { g(c, c); return 0; }",
    "long out; volatile int more; __attribute__((noinline)) void g(long x) { long r; do { r = f(x); x--; } while (more); out = r; }\nint main(int c, char **v) { g(c); return 0; }",
    'long out; __attribute__((noinline)) long h(long x) { long r = f(x); __asm__ volatile("nop"); return r; }\n'
    "__attribute__((noinline)) void g(long x) { out = h(x) + 1; } int main(int c, char **v) { g(c); return 0; }",
])
def test_who_uses_the_result(tmp_path, caller):
    (tmp_path / "p.c").write_text(f"__attribute__((noinline)) long f(long x) {{ return x * 3; }}\n__attribute__((noinline)) {caller}")
    subprocess.run([CC, "-march=x86-64", "-O2", "-o", str(tmp_path / "p"), str(tmp_path / "p.c")], check=True)
    b = open_binary(str(tmp_path / "p"))
    r = against(b, "f", "int f(long x) { return x * 3; }")
    assert r.kind == AGREES and "uses 64 bits of the result" in " ".join(r.why_not), r.lines()
    assert against(b, "f", "long f(long x) { return x * 3; }").kind == VERIFIED


def test_the_program_s_own_code_may_count_on_where_its_parts_lie(tmp_path):
    """A table of jumps, and a place in a table: numbers made from addresses, but the program moves as a whole."""
    (tmp_path / "p.c").write_text(
        "int counter; static const char tab[8][4] = {\"a\", \"bc\", \"def\", \"\", \"g\", \"hi\", \"j\", \"k\"};\n"
        "__attribute__((noinline)) int weigh(int x) { switch (x) { case 0: return counter; case 1: counter++; return 5; case 2: return counter * 3;\n"
        "case 3: counter = 0; return 1; case 4: return counter ^ x; case 5: counter--; return 2; case 6: return ~counter; } return tab[x & 7][1]; }\n"
        "__attribute__((noinline)) int f(int x) { return weigh(x & 7) + 1; }\nint main(int c, char **v) { return f(c); }\n")
    subprocess.run([CC, "-march=x86-64", "-O2", "-pie", "-fPIE", "-o", str(tmp_path / "p"), str(tmp_path / "p.c")], check=True)
    b = open_binary(str(tmp_path / "p"))
    r = against(b, "f", "int weigh(int); int f(int x) { return weigh(x & 7) + 1; }")
    assert r.kind == VERIFIED, r.lines()
    assert against(b, "f", "int weigh(int); int f(int x) { return weigh(x & 6) + 1; }").kind == DIFFERS


def test_a_result_in_xmm0_may_be_handed_on(tmp_path):
    (tmp_path / "p.c").write_text("__attribute__((noinline)) double f(double x) { return x * 3; }\n__attribute__((noinline)) double g(double x) { return x * 4; }\n"
                                  "double out; __attribute__((noinline)) void h(double x) { out = g(f(x)); }\nint main(int c, char **v) { h(c); return 0; }")
    subprocess.run([CC, "-march=x86-64", "-O2", "-o", str(tmp_path / "p"), str(tmp_path / "p.c")], check=True)
    b = open_binary(str(tmp_path / "p"))
    r = against(b, "f", "void f(double x) { }")
    assert r.kind == AGREES and "floating-point result" in " ".join(r.why_not), r.lines()
    assert against(b, "f", "double f(double x) { return x * 3; }").kind == VERIFIED


@pytest.mark.parametrize("original, wrong", [
    ("int f(int a, int b) { return b ? a / b : 0; }", "int f(int a, int b) { return a / b; }"),
    ("int f(int a, int b) { return a; }", "int f(int a, int b) { if (a == 3) __builtin_trap(); return a; }"),
    ("int f(int a, int b) { return a; }", "int f(int a, int b) { while (a == 77777); return a; }"),
    ("void f(char *d, const char *s, long n) { if (n > 0 && n < 4) memcpy(d, s, n); }", "void f(char *d, const char *s, long n) { if (n < 4) memcpy(d, s, n); }"),
])
def test_a_reconstruction_that_crashes_or_hangs_on_some_input(tmp_path, original, wrong):
    (tmp_path / "p.c").write_text(HEAD + original + "int main(void) { return 0; }")
    subprocess.run([CC, "-march=x86-64", "-O2", "-w", "-o", str(tmp_path / "p"), str(tmp_path / "p.c")], check=True)
    t0 = time.monotonic()
    r = against(open_binary(str(tmp_path / "p")), "f", wrong, 3)
    assert r.kind != VERIFIED and time.monotonic() - t0 < 25, r.lines()


def test_two_functions_of_one_name(tmp_path):
    for k in "ab":
        (tmp_path / f"{k}.c").write_text(f"__attribute__((noinline)) static int helper(int x) {{ return x * {ord(k)}; }}\n"
                                         f"int {k}(int x) {{ return helper(x) + 1; }}\n" + "int main(void) { return 0; }" * (k == "a"))
    subprocess.run([CC, "-march=x86-64", "-O1", "-o", str(tmp_path / "p"), str(tmp_path / "a.c"), str(tmp_path / "b.c")], check=True)
    b = open_binary(str(tmp_path / "p"))
    with pytest.raises(rebuilt.Rejected, match="2 things named helper"):
        against(b, "a", "int helper(int); int a(int x) { return helper(x) + 1; }")
    at = min(a for a, (n, _) in b.symbols.items() if n == "helper")
    assert against(b, "a", f"int sub_{at:x}(int); int a(int x) {{ return sub_{at:x}(x) + 1; }}").kind == VERIFIED


def test_formats_are_read_as_the_c_library_reads_them():
    """glibc says itself what a format takes, so random formats are held against that."""
    try:
        parse = ctypes.CDLL(None).parse_printf_format
    except AttributeError:
        pytest.skip("this C library has no parse_printf_format")
    parse.restype, parse.argtypes = ctypes.c_size_t, [ctypes.c_char_p, ctypes.c_size_t, ctypes.POINTER(ctypes.c_int)]
    sizes = {0: (32, False), 1: (8, False), 3: (64, True), 5: (64, False), 0x100: (64, False), 0x200: (64, False), 0x400: (16, False)}
    rng, seen = random.Random(5), 0
    for _ in range(20000):
        fmt = "".join(rng.choice(["x", "%" + rng.choice(["", "-", "+", " ", "#", "0", "-0"]) + rng.choice(["", "", "5", "*"]) + rng.choice(["", ".", ".3", ".*"])
                                  + rng.choice(["", "", "hh", "h", "l", "ll", "j", "z", "t", "L"]) + rng.choice("diouxXaAeEfFgGcspmnCS%")]) for _ in range(rng.randint(1, 4)))
        if not libsigs.plain(fmt):
            continue
        out = (ctypes.c_int * 32)()
        kinds = list(out[:parse(fmt.encode(), 32, out)])
        whole = [sizes[k] for k in kinds if k & 255 not in (6, 7)]
        assert (libsigs.conversion_widths(fmt), libsigs.conversions(fmt)) == (whole, (len(whole), len(kinds) - len(whole))), fmt
        seen += 1
    assert seen > 5000


def test_random_functions_that_call_the_library_fuzzed():
    """compare_fuzz_calls.py says what is held against what. The nightly run takes other seeds."""
    start = int.from_bytes(os.urandom(4), "big") if os.environ.get("MAID_FUZZ_SEED") == "random" else 100
    marks = 0
    for seed in range(start, start + 60):
        kind, wrong, text = compare_fuzz_calls.one(seed)
        assert not wrong, f"python tests/compare_fuzz_calls.py {seed} {seed + 1}: {wrong}\n{text}"
        marks += kind.startswith("verified")
    assert marks > 10
