/* A small command line program whose behaviour (src/maid/outside.py) tests/test_outside.py checks by running it. */
#include <errno.h>
#include <getopt.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

struct conf { int upper; int limit; const char *out; };
static int number, squeeze, verbose;
static struct conf conf = {0, 100, NULL};

static void usage(FILE *f) {
    fputs("Usage: recase [options] [file]\n"
          "  -u          print in capitals\n"
          "  -n          number the lines\n"
          "  -s, --squeeze  leave out empty lines\n"
          "  -l COUNT    stop after COUNT lines\n"
          "  -o FILE     write to FILE\n", f);
}

static void die(const char *what, int status) {
    fprintf(stderr, "recase: %s\n", what);
    exit(status);
}

static int copy(FILE *in, FILE *out) {
    char line[512];
    int n = 0;
    while (fgets(line, sizeof line, in)) {
        if (squeeze && line[0] == '\n') continue;
        if (n >= conf.limit) break;
        n++;
        if (conf.upper)
            for (char *p = line; *p; p++) if (*p >= 'a' && *p <= 'z') *p -= 32;
        if (number) fprintf(out, "%d: ", n);
        fputs(line, out);
    }
    if (verbose) fprintf(stderr, "recase: %d lines\n", n);
    return n;
}

int main(int argc, char **argv) {
    static const struct option longs[] = {{"squeeze", no_argument, 0, 's'}, {"verbose", no_argument, &verbose, 1}, {0, 0, 0, 0}};
    int c;
    FILE *in = stdin, *out = stdout;
    while ((c = getopt_long(argc, argv, "uno:l:sh", longs, NULL)) != -1) {
        switch (c) {
        case 'u': conf.upper = 1; break;
        case 'n': number = 1; break;
        case 's': squeeze = 1; break;
        case 'l': conf.limit = atoi(optarg); if (conf.limit < 1) die("COUNT must be 1 or more", 3); break;
        case 'o': conf.out = optarg; break;
        case 'h': usage(stdout); return 0;
        case 0: break;
        default: usage(stderr); return 2;
        }
    }
    if (optind < argc && !(in = fopen(argv[optind], "r"))) {
        fprintf(stderr, "recase: cannot open %s: %s\n", argv[optind], strerror(errno));
        return 4;
    }
    if (conf.out && !(out = fopen(conf.out, "w"))) die("cannot write", 5);
    if (getenv("RECASE_VERBOSE")) verbose = 1;
    return copy(in, out) ? 0 : 1;
}
