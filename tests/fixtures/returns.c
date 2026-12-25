/* Functions whose return value comes from somewhere else: through a jump to another function (the compiler's
   tail call) and from a call's result. For the values view and the return checks (tests/test_returns.py). */
#include <stdio.h>
#include <stdlib.h>

__attribute__((noinline)) int helper(int x) { return x * 7 + (int)(long)getenv("K"); }

/* gcc and clang -O2: `cmp edi, 1; je -> mov edi, esi; jmp helper`. Only the last path reaches this function's ret. */
__attribute__((noinline)) int by_jump(int mode, int x) {
    if (mode == 1) return helper(x);
    if (mode == 3) return helper(x + 1);
    puts("unknown mode");
    return 0;
}

/* when mode is 0 the value returned is what atoi gave: not an input of this function, and not known here */
__attribute__((noinline)) int by_call(long mode, const char *s) {
    int r;
    if (mode == 0) { r = atoi(s); printf("got %d\n", r); return r; }
    return 9;
}

int main(int argc, char **argv) { return by_jump(argc, atoi(argv[0])) + by_call(argc - 1, argv[0]); }
