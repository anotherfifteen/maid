/* Calls of every shape 32-bit code passes arguments in; built with -m32 by tests/test_stackargs.py. */
#include <getopt.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define FAR __attribute__((noinline, noclone))
struct pair { int a, b; };
struct big { int v[6]; };

FAR int five(int a, int b, int c, int d, int e) { printf("%d %d\n", a, e); return b * c - e + d; }
FAR int first_only(int a, int b) { (void)b; return a + 1; }
FAR int none(void) { static volatile int n; return n++; }
FAR long long wide(long long a, int b) { return a * b; }
FAR double real(int k, double a, float f) { return a * f + k; }
FAR int many(const char *f, ...) { va_list v; va_start(v, f); int r = va_arg(v, int); va_end(v); return r + *f; }
FAR __attribute__((fastcall)) int fast(int a, int b, int c) { return a / (b | 1) - c; }
FAR __attribute__((stdcall)) int takes_off(int a, int b, int c) { return a * b + c; }
FAR struct big gives(int a, int b) { struct big r = {{a, b, a + b, a - b, 1, 2}}; return r; }
FAR int by_value(struct pair p, int c) { return p.a * p.b + c; }
FAR int hands_on(int a, int b, int c, int d, int e) { return five(a + 1, b, c, d, e); }
FAR int large_frame(int n, int m) { char buf[n + 16]; memset(buf, m, sizeof buf); return buf[n / 2]; }

int main(int argc, char **argv) {
    static const struct option longs[] = {{"alpha", 0, 0, 'a'}, {"beta", 1, 0, 'b'}, {0, 0, 0, 0}};
    int o, r = 0;
    while ((o = getopt_long(argc, argv, "ab:", longs, 0)) != -1) {
        if (o == '?') exit(3);
        r += o;
    }
    struct pair p = {argc, r};
    struct big g = gives(argc, 9);
    r += five(1, argc, 3, 4, 5) + first_only(argc, 77) + none() + (int)wide(argc, 3) + (int)real(argc, 2.5, 0.5f);
    r += many("x", argc, 8) + fast(argc, 7, r) + takes_off(argc, 6, 5) + by_value(p, 11) + g.v[argc & 3];
    r += hands_on(argc, 1, 2, 3, 4) + large_frame(argc & 15, 2);
    printf("%s %d\n", argv[0], r);
    return r & 1;
}
