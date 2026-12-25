/* A help text the program prints through a function of its own, one character at a time, so that no print of the
 * text is seen. What the help names: a run of letters in brackets written with spaces, an option with the name of
 * its value written next to it (-Dname is -D), two letters named together in a sentence (-ab is -a and -b), a
 * number that is an option (-2, a line begins with it) and one that is not (-1, in a sentence), and an option
 * the code never reads (-z). */
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>

static int all, brief, two;
static const char *name = "none", *out = "-";

/* not static, and called with more than one text: a compiler then keeps the text an argument of the call */
__attribute__((noinline)) void say(FILE *to, const char *s)
{
    while (*s)
        putc(*s++, to);
}

static void usage(int status)
{
    say(status ? stderr : stdout,
        "usage: helps [ -ab ] [-Dname] [-o file] file\n"
        "  -a        all of it\n"
        "  -b        brief\n"
        "  -Dname    define name\n"
        "  -o file   write to file\n"
        "  -2        two columns\n"
        "  -h        this help\n"
        "  -z        compress\n"
        "With -ab both are on. A width of -1 means no limit.\n");
    exit(status);
}

int main(int argc, char **argv)
{
    int c;
    while ((c = getopt(argc, argv, "abD:o:2h")) != -1) {
        switch (c) {
        case 'a':
            all = 1;
            break;
        case 'b':
            brief = 1;
            break;
        case 'D':
            name = optarg;
            break;
        case 'o':
            out = optarg;
            break;
        case '2':
            two = 1;
            break;
        case 'h':
            usage(0);
            break;
        default:
            usage(2);
        }
    }
    if (optind >= argc) {
        say(stderr, "helps: no file\n");
        usage(2);
    }
    printf("%s %s %s %d%d%d\n", argv[optind], name, out, all, brief, two);
    return 0;
}
