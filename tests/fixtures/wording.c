/* Functions whose contract is easy to put in the wrong words: tests/test_wording.py says which words are right. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

int g, h, seen[8];
unsigned char ub;
signed char sb;
long total;
struct box { int a, b, c, d, e, f; };

/* what a loop leaves is not decided by one time round */
int any_equal(int *p, int n, int k) { int found = 0; for (int i = 0; i < n; i++) if (p[i] == k) { found = 1; g++; } return found; }
int last_negative(int *p, int n) { int r = 0; for (int i = 0; i < n; i++) if (p[i] < 0) { r = p[i]; g = i; } return r; }

/* a structure handed over on the stack, a floating-point result, a result kept through a call */
int from_box(int x, struct box s) { return x + s.d; }
double squared(double x) { return x * x; }
int scaled(int x) { total += x; return x * 7; }
void quiet(void) { h++; }
int keeps(int x) { int r = scaled(x); quiet(); return r; }

/* 64-bit divisions and products */
long tenth(long x) { return x / 10; }
unsigned long utenth(unsigned long x) { return x / 10; }
unsigned long high(unsigned long a, unsigned long b) { return ((unsigned __int128)a * b) >> 64; }

/* a variable read before it is changed */
int swap_old(int x) { int o = g; g = h + x; return o; }
int was_nine(int *p) { int t = *p; *p = 0; if (t == 9) puts("nine"); return 0; }

/* signed and unsigned */
int byte_high(void) { return ub > 200 ? 11 : 22; }
int byte_low(void) { return sb < -3 ? 11 : 22; }
int above(unsigned a, unsigned b) { return a > b ? 11 : 22; }
int widened(unsigned a, long b) { return (long)a > b ? 11 : 22; }
int pick(int x) {
    switch (x) { case 0: return 95; case 2: return 112; case 5: return 129; case 8: return 146; }
    return 163;
}
int far_below(int a) { return a >= -70000 ? 11 : 22; }
unsigned ushift(unsigned a) { return a >> 3; }
int divided(unsigned a, unsigned b) { return a / b; }

/* a jump through a table reads the table, not what the call gave */
int plus_one(int x) { h = x; return x + 100; }
int plus_two(int x) { h = x; return x + 200; }
int (*steps[])(int) = {plus_one, plus_two};
int by_table(int i, int x) { plus_one(3); return steps[i](x) + 1; }

/* two ways to the same place keep what each way knew */
int search(int *a, int n, int k) {
    int lo = 0, hi = n - 1;
    while (lo <= hi) { int m = (lo + hi) / 2; if (a[m] == k) return m; if (a[m] < k) lo = m + 1; else hi = m - 1; }
    return -1;
}

/* instructions of newer processors */
#ifdef __x86_64__
#define NEW __attribute__((target("bmi,bmi2")))
#else
#define NEW
#endif
NEW unsigned rotated(unsigned x) { return x >> 7 | x << 25; }
NEW long moved_down(long x, int n) { return x >> n; }
NEW unsigned long moved_up(unsigned long x, int n) { return x << n; }
NEW unsigned without(unsigned a, unsigned b) { return ~a & b; }
NEW unsigned lowest_bit(unsigned a) { return a & -a; }
NEW int one_bit(unsigned a) { return (a & (a - 1)) == 0 ? 7 : 9; }

int main(int c, char **v) {
    struct box s = {c, 2, 3, 4, 5, 6};
    long t = any_equal(seen, 8, c) + last_negative(seen, 8) + from_box(c, s) + keeps(c) + tenth(c) + utenth(c) + high(c, c)
        + swap_old(c) + was_nine(&seen[c & 7]) + byte_high() + byte_low() + above(c, g) + widened(c, g) + pick(c) + far_below(c)
        + ushift(c) + divided(c, c) + by_table(c & 1, c) + search(seen, 8, c)
        + rotated(c) + moved_down(c, 3) + moved_up(c, 3) + without(c, g) + lowest_bit(c) + one_bit(c);
    printf("%ld %f\n", t, squared(c));
    return 0;
}
