/* An option that is one of two ways to something: the other way runs it without the option. */
#include <stdio.h>
#include <unistd.h>

static int force;

__attribute__((noinline)) static void show(const char *s)
{
    if (force || s[0] == '#')
        puts("shown"); /* with -f, and also without it for a line that starts with '#' */
    if (force)
        puts("forced"); /* only with -f */
}

int main(int argc, char **argv)
{
    int c;
    char line[64];
    while ((c = getopt(argc, argv, "f")) != -1) {
        if (c != 'f')
            return 2;
        force = 1;
    }
    while (fgets(line, sizeof line, stdin))
        show(line);
    return 0;
}
