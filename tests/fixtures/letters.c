/* Options a program reads in its own loop, a letter at a time: letters -vq -n 3 file.
 * The usage text names -x as well, which the code never looks at. */
#include <stdio.h>
#include <stdlib.h>

static int verbose, quiet, count = 1;

static void usage(void) {
    fprintf(stderr, "usage: letters [-hqv] [-n count] [-x] file\n");
    exit(2);
}

int main(int argc, char **argv) {
    int i;
    for (i = 1; i < argc && argv[i][0] == '-' && argv[i][1]; i++) {
        for (const char *p = argv[i] + 1; *p; p++) {
            switch (*p) {
            case 'v':
                verbose++;
                break;
            case 'q':
                quiet = 1;
                break;
            case 'n':
                if (++i >= argc)
                    usage();
                count = atoi(argv[i]);
                break;
            case 'h':
                usage();
                break;
            default:
                fprintf(stderr, "letters: unknown option -%c\n", *p);
                return 2;
            }
        }
    }
    if (i >= argc)
        usage();
    for (int k = 0; k < count; k++) {
        if (verbose)
            printf("%d: ", k + 1);
        if (!quiet)
            puts(argv[i]);
    }
    return 0;
}
