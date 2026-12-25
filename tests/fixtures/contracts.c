/* Functions whose contract (src/maid/contracts.py) tests/test_contracts.py checks by calling them. */
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

struct item { int kind; long size; char name[16]; struct item *next; };
int verbose, limit = 100;
char *label = "none";
struct item *items;

int clamp(int x, int lo, int hi) { if (x < lo) return lo; if (x > hi) return hi; return x; }
int sign(long x) { return x < 0 ? -1 : x > 0; }
int kind_of(int c) {
    switch (c) {
    case 'a': case 'e': case 'i': case 'o': case 'u': return 1;
    case ' ': case '\t': return 2;
    case '0': return 3;
    case '-': return -4;
    }
    return 0;
}
int dense(int c) {
    switch (c) {
    case 10: return 7; case 11: return 3; case 12: return 9; case 13: return 1; case 14: return 12;
    case 15: return 44; case 16: return 7; case 18: return 5;
    }
    return -1;
}
int is_digit(char c) { return c >= '0' && c <= '9'; }
unsigned tens(unsigned x) { return x / 10; }
int last_digit(unsigned x) { return x % 10; }
int days(int year) { return year % 4 == 0 && (year % 100 != 0 || year % 400 == 0) ? 366 : 365; }
int nested(int a, int b) {
    if (a > 10) { if (b == 3) return 1; if (b < 0 && a < 50) return 2; return 3; }
    if (a == b) return 4;
    return b > a ? 5 : 6;
}
long mix(long a, long b) { return (a & 0xff) * 3 + (b << 4) - 7; }
int size_ok(const struct item *p) { if (!p) return -1; if (p->kind != 2) return 0; return p->size > 64 ? 1 : p->size == 0 ? 2 : 3; }
int first_is(const char *s, int c) { return s[0] == c && s[1] != 0; }
int count(const char *s, int c) { int n = 0; for (; *s; s++) if (*s == c) n++; return n; }
unsigned char low(int x) { return x + 1; }
int seven(int a, int b, int c, int d, int e, int f, int g) { return g > 5 ? a + g : b - f + c * d * e; }

void set_verbose(int on) { verbose = on; if (on > 1) limit = 0; }
void fatal(const char *what, int code) { fprintf(stderr, "fatal: %s\n", what); exit(code); }
int sum(int n, ...) { va_list a; int t = 0; va_start(a, n); while (n-- > 0) t += va_arg(a, int); va_end(a); return t; }
struct item *push(int kind, long size) {
    struct item *p = malloc(sizeof *p);
    if (!p) fatal("out of memory", 3);
    p->kind = kind; p->size = size; p->name[0] = 0; p->next = items; items = p;
    return p;
}
int swap(int *a, int *b) { int t = *a; *a = *b; *b = t; return t; }
double half(double x) { return x / 2; }
double square(double x) { return x * x; }
