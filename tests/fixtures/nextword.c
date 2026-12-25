/* Is a condition after an option about its own word or the next one? (src/maid/outside.py). tests/test_outside.py runs it. */
#include <stdio.h>
int quiet, wide;
int main(int argc, char **argv) {
    for (int i = 1; i + 1 < argc; i++) {
        if (argv[i][0] == '-' && argv[i][1] == 'q' && argv[i + 1][0] == 0) quiet = 1;
        if (argv[i][0] == '-' && argv[i][1] == 'w' && argv[i][2] == 0) wide = 1;
    }
    if (quiet) puts("hush");
    if (wide) puts("broad");
    return 0;
}
