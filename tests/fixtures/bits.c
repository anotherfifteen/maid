/* Options that each set one bit of a variable: compilers end the branches in one store. Two of them have names
   that differ by a colon. The words come through a pointer that is put aside in the frame, for sscanf. */
#include <getopt.h>
#include <stdio.h>
#include <string.h>

static unsigned long flags;
static int depth, own;

enum { RECURSE = 1, QUIET = 2, SAME = 4, LINKS = 8, DELETE = 16, EMPTY = 32, HARD = 64, SIZE = 128, OMIT = 256, AFTER = 512, SURE = 1024 };

static const struct option names[] = {
    {"recurse", 0, NULL, 'r'}, {"recurse:", 0, NULL, 'R'}, {"quiet", 0, NULL, 'q'}, {"same", 0, NULL, '1'}, {"links", 0, NULL, 's'},
    {"delete", 0, NULL, 'd'}, {"empty", 0, NULL, 'n'}, {"hard", 0, NULL, 'H'}, {"size", 0, NULL, 'S'}, {"omit", 0, NULL, 'f'},
    {"sure", 0, NULL, 'N'}, {NULL, 0, NULL, 0}};

/* -k and -j N, read a letter at a time; the address of depth's value is shared */
__attribute__((noinline)) static int words(int argc, char **argv) {
    for (int i = 0; i < argc; i++) {
        char *at = argv[i];
        int n = 0;
        if (*at++ != '-')
            return 1;
        while (*at)
            switch (*at++) {
            case 'k': own = 5; break;
            case 'j':
                if (++i >= argc || sscanf(argv[i], "%d", &n) != 1)
                    return 2;
                depth = n;
                at = "";
                break;
            default: return 3;
            }
    }
    return 0;
}

int main(int argc, char **argv) {
    int c;
    while ((c = getopt_long(argc, argv, "+rRq1sdnHSfN", names, NULL)) != -1)
        switch (c) {
        case 'r': flags |= RECURSE; break;
        case 'R': flags |= AFTER; break;
        case 'q': flags |= QUIET; break;
        case '1': flags |= SAME; break;
        case 's': flags |= LINKS; break;
        case 'd': flags |= DELETE; break;
        case 'n': flags |= EMPTY; break;
        case 'H': flags |= HARD; break;
        case 'S': flags |= SIZE; break;
        case 'f': flags |= OMIT; break;
        case 'N': flags |= SURE; break;
        default:
            fputs("usage: bits [options] [+ -k -j N]\n"
                  " -r --recurse   go into every directory\n"
                  " -R --recurse:  go into those named after it\n"
                  " -q --quiet     say less\n", stderr);
            return 2;
        }
    if (optind < argc && !strcmp(argv[optind], "+") && words(argc - optind - 1, argv + optind + 1))
        return 3;
    if (flags & RECURSE) puts("recurse");
    if (flags & AFTER) puts("after");
    if (!(flags & QUIET)) puts("progress");
    if (flags & SAME) puts("same");
    if (flags & LINKS) puts("links");
    if (flags & DELETE) puts("delete");
    if (flags & EMPTY) puts("empty");
    if (flags & HARD) puts("hard");
    if (flags & SIZE) puts("size");
    if (flags & OMIT) puts("omit");
    if (flags & SURE) puts("sure");
    if (own) puts("own");
    if (depth) printf("depth %d\n", depth);
    return 0;
}
