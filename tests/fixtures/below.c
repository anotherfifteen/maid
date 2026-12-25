/* A structure in a function's frame, of which only the address of a later member is given away: code that has it
   may step back to the start (container_of) and change what lies below the address it was given. */
#include <stddef.h>
#include <stdlib.h>

struct node {
    struct node *next;
};
struct item {
    long count;
    struct node link;
    long after;
};
#define ITEM(n) ((struct item *)((char *)(n)-offsetof(struct item, link)))

struct node *head;

__attribute__((noinline)) void mark(struct node *n)
{
    ITEM(n)->count = 5;
}

__attribute__((noinline)) void through(struct node *n)
{
    n->next = head;
    mark(n);
}

__attribute__((noinline)) void push(struct node *n)
{
    n->next = head;
    head = n;
}

__attribute__((noinline)) void all(void)
{
    struct node *n;
    for (n = head; n; n = n->next)
        ITEM(n)->count += 1;
}

long given(void) /* 5 */
{
    struct item it = {1, {0}, 3};
    mark(&it.link);
    return it.count;
}

long given_on(void) /* 5 */
{
    struct item it = {1, {0}, 3};
    through(&it.link);
    return it.count;
}

long listed(void) /* 2 when the list was empty */
{
    struct item it = {1, {0}, 3};
    push(&it.link);
    all();
    head = it.link.next;
    return it.count;
}

long called(void (*f)(struct node *)) /* 5 for f = mark */
{
    struct item it = {1, {0}, 3};
    f(&it.link);
    return it.count;
}

long whole(void) /* 1: push writes nothing below the address it is given */
{
    struct item it = {1, {0}, 3};
    push(&it.link);
    head = it.link.next;
    return it.count;
}

void (*const table[])(struct node *) = {mark, push};
