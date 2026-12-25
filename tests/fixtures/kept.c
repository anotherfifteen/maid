/* Options that set a variable the compiler keeps in a register: no write to memory says what -u, -x and -n do.
 * flags [-u] [-x] [-n] file */
#include <ctype.h>
#include <stdio.h>
#include <string.h>

int main(int argc, char **argv) {
    int upper = 0, hex = 0, count = 0;
    const char *file = NULL;
    for (int i = 1; i < argc; i++) {
        if (!strcmp(argv[i], "-u"))
            upper = 1;
        else if (!strcmp(argv[i], "-x"))
            hex = 1;
        else if (!strcmp(argv[i], "-n"))
            count = 1;
        else if (argv[i][0] == '-') {
            fprintf(stderr, "usage: flags [-u] [-x] [-n] file\n");
            return 2;
        } else
            file = argv[i];
    }
    FILE *f = file ? fopen(file, "r") : stdin;
    if (!f) {
        perror(file);
        return 1;
    }
    int c;
    long n = 0;
    while ((c = getc(f)) != EOF) {
        if (upper)
            c = toupper(c);
        if (hex)
            printf("%02x", c);
        else
            putchar(c);
        n++;
    }
    if (count)
        fprintf(stderr, "%ld bytes\n", n);
    return 0;
}
