/* Options kept in local variables: one that decides what is printed, one that is passed on, one with a value,
   and getopt's own variable moved on by hand. */
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>

__attribute__((noinline)) static int show(const char *text, int loose, int width) {
    if (loose)
        puts("loose");
    return printf("%s %d\n", text, width) < 0;
}

__attribute__((noinline)) static void define(int kind, const char *name) {
    printf("%d %s\n", kind, name);
}

int main(int argc, char **argv) {
    int c, quiet = 0, loose = 0, width = 72;
    const char *out = NULL;
    while ((c = getopt(argc, argv, "qlw:o:i:D:")) != -1)
        switch (c) {
        case 'q': quiet = 1; break;
        case 'l': loose = 1; break;
        case 'w': width = atoi(optarg); break;
        case 'o': out = optarg; break;
        case 'i': optarg++; /* fall through */
        case 'D': define(3, optarg); break;
        default: fputs("usage: flags [-ql] [-w width] [-o file] [-i name] [-D name]\n", stderr); return 2;
        }
    if (out != NULL)
        printf("to %s\n", out);
    if (!quiet)
        puts("starting");
    return show(argc > 3 ? "more" : "-", loose, width);
}
