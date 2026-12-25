/* Options that change a variable by a step instead of setting it (src/maid/outside.py). tests/test_outside.py runs it. */
#include <stdio.h>
#include <unistd.h>

static int level = 3, flags = 5, factor = 2, more;

__attribute__((noinline)) static void show(void) {
    if (level == 0) puts("quiet");
    if (level == 2) puts("two");
    if (level == 4) puts("four");
    if (flags & 8) puts("eight");
    if (!(flags & 4)) puts("narrow");
    if (factor == 3) puts("three");
    if (factor == 6) puts("six");
    if (more) puts("more");
}

int main(int argc, char **argv) {
    int c;
    while ((c = getopt(argc, argv, "qdfwtvb")) != -1)
        switch (c) {
        case 'q': level -= 3; break;
        case 'd': level--; break;
        case 'f': flags |= 8; break;
        case 'w': flags &= ~4; break;
        case 't': factor *= 3; break;
        case 'v': more++; break;
        case 'b': more++; if (argc > 2) level = 2; else level = 0; break;
        default: return 2;
        }
    show();
    return 0;
}
