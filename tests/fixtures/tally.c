/* An exit status that a loop carries: the lengths of the words, each and one more, summed.
 * With no word the status is 0, what the sum began as. With six words or more the program ends through exit(n),
 * and by then every time round has added to n: 0 is no status of that call. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

int main(int argc, char **argv)
{
    int n = 0;
    for (int i = 1; i < argc; i++)
        n += (int)strlen(argv[i]) + 1;
    if (argc > 6)
        exit(n);
    puts("few");
    return n;
}
