/* Functions that read some of their argument registers and not others, for the question "which registers does
   this function take" (tests/test_argregs.py). */
#include <stdio.h>
#include <stdlib.h>

/* each function as written: no inlining, and (gcc) no clone with the unused parameters removed */
#ifdef __clang__
#define KEEP __attribute__((noinline))
#else
#define KEEP __attribute__((noinline, noipa))
#endif

KEEP int one(int a) { return a * 3 + 1; }
KEEP int two(int a, int b) { return a * 5 - b; }
KEEP int second_only(int a, int b, int c) { (void)a; (void)c; return b ^ 0x55; }
KEEP int forwards(int a, int b) { return two(a, b); }     /* a jump to two: it takes what two takes */
KEEP int prints(int a) { return printf("%d\n", a); }    /* printf may read any register */
KEEP int none(void) { return (int)(long)getenv("HOME"); }
KEEP int caller(int a, int b) { return one(b) + forwards(a, b) + second_only(1, a, 3); }

int main(int argc, char **argv) {
    return caller(argc, atoi(argv[0])) + prints(argc) + none();
}
