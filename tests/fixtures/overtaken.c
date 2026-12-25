/* Values a loop has moved on from: what a way brought to a join was made of i, and i is another one by the time
   the result is read; and conditions about what the last round but one held. */
#include <stdio.h>

int calls;

__attribute__((noinline)) int note(int x)
{
    calls += x;
    return calls;
}

int last_set(const int *p, int n) /* where the last one that is not 0 stands, from 1 */
{
    int i, last = 0;
    for (i = 0; i < n; i++)
        if (p[i])
            last = i + 1;
    return last;
}

int longest(const char *s) /* the length of the longest word */
{
    int now = 0, best = 0;
    for (; *s; s++) {
        now = *s == ' ' ? 0 : now + 1;
        if (now > best)
            best = now;
    }
    return best;
}

int before(const int *p, int n) /* the one before the first 0 */
{
    int i, old = -1;
    for (i = 0; i < n; i++) {
        if (!p[i])
            break;
        old = p[i];
    }
    return old;
}

int two_back(const int *p, int n)
{
    int i, a = 1, b = 2;
    for (i = 0; i < n; i++) {
        a = b;
        b = p[i];
    }
    return a;
}

int kept(const int *p, int n) /* what note() was last given for a value over 3 */
{
    int i, r = 0, k;
    for (i = 0; i < n; i++) {
        k = p[i];
        if (k > 3)
            r = k;
        note(k);
    }
    if (r)
        note(r);
    return r;
}

int told(const int *p, int n) /* writes and calls after the loop, on what the loop found */
{
    int i, at = -1;
    for (i = 0; i < n; i++)
        if (p[i] == 7)
            at = i;
    if (at >= 0) {
        calls = at;
        note(p[at]);
    }
    return at >= 0;
}

int main(int argc, char **argv)
{
    int v[4] = {1, 7, argc, 0};
    printf("%d %d %d %d %d %d\n", last_set(v, 4), longest(argv[0]), before(v, 4), two_back(v, 4), kept(v, 4), told(v, 4));
    return 0;
}
