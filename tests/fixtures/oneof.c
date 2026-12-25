/* One write, to one of two variables by the way that led to it. */
#include <stdio.h>
#include <stdlib.h>

int first, second;

__attribute__((noinline)) void mark(int which, int how) {
    int *p;
    if (which == 3) {
        puts("the first");
        p = &first;
    } else {
        puts("the second");
        p = &second;
    }
    *p = how;
}

int main(int argc, char **argv) {
    mark(argc, argc > 1 ? atoi(argv[1]) : 0);
    return first + second;
}
