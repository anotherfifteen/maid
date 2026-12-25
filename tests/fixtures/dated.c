/* What a compare or a copy reads, changed before the jump or the call that uses it. */
#include <math.h>
#include <stdio.h>

struct item { int state; int n; struct item *next; char *p; };
int flag, count;

__attribute__((noinline)) int first_time(void) {
    if (flag == 5) { flag = 1; puts("a"); return 1; }
    flag = 1;
    puts("b");
    return 7;
}

__attribute__((noinline)) int take(struct item *s) {
    int old = s->state;
    s->state = 3;
    if (old == 5) { puts("a"); return 1; }
    return 7;
}

__attribute__((noinline)) int swap_out(int *x) {
    int old = *x;
    *x = 0;
    return old ? puts("a") : printf("%d", 3);
}

__attribute__((noinline)) int cut(struct item *s) {
    if (s->n > 100) { s->n = 0; puts("over"); } else s->n = 0;
    return 2;
}

__attribute__((noinline)) int below(int x) { return x > -5 ? puts("big") : puts("small"); }

__attribute__((noinline)) double pick(double a, double b, double *o) {
    *o = a > b ? 1.0 : 2.0;
    if (a > b) puts("q");
    return a;
}

__attribute__((noinline)) double grow(double a) { return pow(a, 2.5); }

__attribute__((noinline)) int pass(struct item *s, int k) { return printf("%d %d %s\n", s->n, k + 2, s->p); }

__attribute__((noinline)) int shift(int a, int b, int c) { return printf("%d %d %d\n", b, c, a); }

int main(int argc, char **argv) {
    struct item s = {argc, argc, 0, argv[0]};
    double o;
    int n = first_time() + take(&s) + swap_out(&argc) + cut(&s) + below(argc) + pass(&s, argc) + shift(1, argc, 3);
    printf("%d %f %f\n", n, pick(argc, 2, &o), grow(argc));
    return 0;
}
