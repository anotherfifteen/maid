/* Locals whose address the function gives away, in the ways compilers write that. Each function returns something other
   than what its own instructions last stored. */
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <wchar.h>
#define NI __attribute__((noinline))

struct pair { int *a, *b; };
struct node { struct node *next; int v; };
struct holder { int a, b; struct node n; };
static struct node list;

NI void fill(struct pair *p) { *p->a = 40; *p->b = 2; }
NI void before(char *p) { p[-1] = 'n'; }
NI int *same(int *p) { *p += 1; return p; }
NI void add(struct node *n) { struct holder *h = (struct holder *)((char *)n - 8); h->a = 70; n->next = &list; }

NI int two(void) { int x = 1, y = 2; struct pair v = {&x, &y}; fill(&v); return x + y; }
NI int lower(void) { char b[16]; b[15] = 0; b[14] = 'x'; before(b + 15); return b[14]; }
NI int around(void) { struct holder c; c.a = 7; c.b = 3; add(&c.n); return c.a; }
NI int found(int c) { char b[4] = {'a', 'b', 'c', 0}; char *p = strchr(b, c); if (p) *p = 'z'; return b[0]; }
NI int other_name(void) { int x = 1; int *p = same(&x); int a = *p; x = 5; int r = *p - a; same(p); return r; }
NI int wide(wchar_t w) { char b[16]; b[0] = '?'; wctomb(b, w); return b[0]; }
NI int why(const char *p) { errno = 0; access(p, F_OK); return errno; }
NI int minus_one(int k) { puts("x"); return -1; }

#ifndef __clang__
/* reached through r10, which points at the frame of the function around it */
int nested(int k) { int x = 1; NI void in(void) { x += k; } in(); return x; }
#else
int nested(int k) { return k + 1; }
#endif

int main(int c, char **v) {
    printf("%d %d %d %d ", two(), lower(), around(), found('a'));
    printf("%d ", nested(41));
    printf("%d %d %d %d\n", other_name(), wide('A'), why("/nope/nope"), minus_one(c));
    return 0;
}
