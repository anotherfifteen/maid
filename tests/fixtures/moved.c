/* Letters of an option word read through a pointer that other functions get the address of: moved -k12b3 -vz file.
 * number() moves it on along the word. from_env() puts another text there, whose letters are no options. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int verbose, zero, size = 4, rounds = 1, mode, first, step = 1, last = 9, plain, upper;

__attribute__((noinline)) static unsigned number(const char **at) {
    unsigned n = 0;
    while (**at >= '0' && **at <= '9') {
        n = n * 10 + (unsigned)(**at - '0');
        (*at)++;
    }
    if (**at == 'K') {
        n *= 1024;
        ++*at;
    }
    return n;
}

__attribute__((noinline)) static void from_env(const char **at) {
    const char *t = getenv("MOVED_MODE");
    if (t)
        *at = t;
}

__attribute__((noinline)) static void asked(const char *word) {
    const char *how = word;
    from_env(&how);
    if (how[0] == '-' && how[1] == 'q')
        mode = 7;
}

int main(int argc, char **argv) {
    int i;
    for (i = 1; i < argc; i++) {
        const char *p = argv[i];
        if (*p != '-')
            break;
        p++;
        while (*p) {
            switch (*p) {
            case 'v': verbose = 1; p++; break;
            case 'z': zero = 1; p++; break;
            case 'k': p++; size = (int)number(&p); break;
            case 'b': p++; rounds = (int)number(&p); break;
            case 'f': p++; first = (int)number(&p); break;
            case 's': p++; step = (int)number(&p); break;
            case 'l': p++; last = (int)number(&p); break;
            case 'p': plain = 1; p++; break;
            case 'u': upper = 1; p++; break;
            case 'h': puts("moved: write numbers"); return 0;
            default: fputs("moved: unknown option\n", stderr); return 2;
            }
        }
    }
    asked(argv[argc - 1]);
    for (int k = 0; k < rounds; k++)
        printf("%d %d %d %d %d %d%c", size, verbose, mode, first, step, last, zero ? 0 : '\n');
    if (plain != upper)
        puts(plain ? "plain" : "UPPER");
    return 0;
}
