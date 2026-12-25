/* A program that reads its command line by itself: a word to choose what to do, and options after it. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int quiet;
static int width = 72;

static int add(int argc, char **argv) {
    long t = 0;
    for (int i = 0; i < argc; i++) t += strtol(argv[i], NULL, 10);
    if (!quiet) printf("sum: ");
    printf("%ld\n", t);
    return 0;
}

int main(int argc, char **argv) {
    int i;
    for (i = 1; i < argc && argv[i][0] == '-'; i++) {
        if (!strcmp(argv[i], "--quiet") || !strcmp(argv[i], "-q")) quiet = 1;
        else if (!strcmp(argv[i], "--width")) {
            if (++i == argc) { fprintf(stderr, "--width needs a value\n"); return 6; }
            width = atoi(argv[i]);
        } else { fprintf(stderr, "unknown option %s\n", argv[i]); return 7; }
    }
    if (i == argc) { puts("nothing to do"); return 8; }
    if (!strcmp(argv[i], "add")) return add(argc - i - 1, argv + i + 1);
    if (!strcmp(argv[i], "rule")) { for (int k = 0; k < width; k++) putchar('-'); putchar('\n'); return 0; }
    fprintf(stderr, "unknown command %s\n", argv[i]);
    return 9;
}
