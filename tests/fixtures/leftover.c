/* What is in eax at the end of a function that returns nothing, and arguments handed over on the stack. */
#include <stdio.h>

long box[4];
int seen;

void clear(long *p) /* gcc: xor eax, eax; three stores of rax. Only called through a pointer */
{
    p[0] = 0;
    p[1] = 0;
    p[2] = 0;
}

void tripled(int *p, int v) /* every compiler works this out in eax, stores it and leaves it there. Only called through a pointer */
{
    *p = v * 3 + 1;
}

__attribute__((noinline)) void complain(const char *what)
{
    if (*what)
        seen = 0;
    fprintf(stderr, "%s\n", what);
}

__attribute__((noinline)) int minus(int x) /* gcc -Os: call complain; or eax, -1 */
{
    complain("no");
    if (seen > x)
        complain("too large");
    return -1;
}

__attribute__((noinline)) int nine(int a, int b, int c, int d, int e, int f, int g, int h, int i)
{
    return a + b + c + d + e + f + g * h - i;
}

__attribute__((noinline)) int hand_over(int x)
{
    char name[24];
    snprintf(name, sizeof name, "%d", x); /* other code has had an address in this frame */
    return nine(1, 2, 3, 4, 5, 6, 77, x, 99) + name[0];
}

static __attribute__((noinline)) void count(void)
{
    seen++;
}

__attribute__((noinline)) int before(void) /* gcc -O2: eax is read, and still there after the call: count never writes it */
{
    int was = seen;
    count();
    return was;
}

void (*volatile use)(long *) = clear;
void (*volatile put)(int *, int) = tripled;

int main(int argc, char **argv)
{
    use(box);
    put(&seen, argc);
    return minus(argc) + hand_over(argc) + before() + argv[0][0];
}
