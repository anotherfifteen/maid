/* Values a function's paths do not settle: what a callee stores, what lies in memory, code moved out of line. */
#include <stdio.h>
#include <string.h>
#define NI __attribute__((noinline))

struct s { long a, b, c[30]; };
volatile int setting = 1234;
int total;

__attribute__((cold, noinline)) void rare(int a) { total += a; puts("rare"); }

/* gcc puts the unlikely branch into another section, and it jumps back */
NI int far_branch(int x, int y) {
    if (__builtin_expect(x > 100, 0)) {
        if (y & 1) rare(x); else rare(y);
        total = x;
        puts("m");
        if (y > 9) total++; else total = 4;
        return 5;
    }
    return x * 2;
}

NI int scan(const char *t) { int x = 0; sscanf(t, "%d", &x); return x; }
NI int scan_if(long m, const char *t) { int x = 0; if (m == 0) { sscanf(t, "%d", &x); return x; } return 9; }
NI int read_setting(long m) { if (m == 0) return setting; return 9; }
NI int late(int gap) { if (gap > 1000) return 1; return setting == 0; }
NI long clear(struct s *p, long k) { p->b = k; if (p->c[2]) memset(p, 0, sizeof *p); p->a = 1; return p->b; }
NI int out(int *p) { *p = 0; return 1; }
NI int use_out(void) { int x = 9; out(&x); return x; }

NI long negate(long a) { total++; return -a; }
NI long calc(unsigned op, long a) {
    switch (op) {
    case 0: return a + 7;
    case 1: return a * 8;
    case 2: return negate(a);
    case 3: return a >> 3;
    case 4: return ~a;
    case 5: return a ^ 9;
    default: return 0;
    }
}

/* the table starts at case 3 */
NI long route(long a, long b) {
    switch (a) {
    case 3: return 11;
    case 4: return b * 22;
    case 5: return b + 33;
    case 6: return 44;
    case 7: return b ^ 55;
    case 8: return 66;
    case 9: return b - 77;
    }
    return b;
}

typedef int (*fn)(int, int, int);
NI static int plus(int a, int b, int c) { return a + b * c; }
NI static int minus(int a, int b, int c) { return a - b * c; }
static fn const table[4] = {plus, minus, plus, minus};
NI int pick(int a, int b, int c, unsigned k) { if (k > 3) return 0; return table[k](a, b, c); }

int main(int c, char **v) {
    struct s s = {0};
    s.c[2] = 1;
    printf("%d %d %d %d\n", far_branch(c, 2), scan("42"), scan_if(0, "77"), read_setting(0));
    printf("%ld %d %ld\n", clear(&s, 9), use_out() + late(c), calc(c, 3) + route(c + 2, 3) + pick(10, 20, 30, c));
    return 0;
}
