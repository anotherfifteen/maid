/* Branches whose direction a claim can get backwards: tests/test_claimcheck3.py. */
#include <err.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

__attribute__((noinline)) int big(int x) { return x > 1000 ? 1 : 0; }
__attribute__((noinline)) int same(const char *a) {
    if (strcmp(a, "open sesame") == 0) { puts("open"); return 7; }
    return 3;
}
__attribute__((noinline)) int ready(int x) { return x * 37 % 11 == 4; }
__attribute__((noinline)) int guard(int x) {
    if (ready(x)) { puts("stop"); exit(2); }
    puts("go");
    return 0;
}
__attribute__((noinline)) int plain(int x) {
    if (x == 5) puts("five");
    return x + 1;
}
__attribute__((noinline)) int looks(const char *a, int x) {
    if (x == 5) return strcmp(a, "secret");
    puts("secret");
    return 9;
}
__attribute__((noinline)) void die(int x) { if (x != 77) { puts("dying"); exit(x); } }
__attribute__((noinline)) int helper(int x) {
    if (x == 5) die(3);
    return x + 2;
}
__attribute__((noinline)) int fails(int x) {
    if (x == 5) errx(4, "five");
    return x + 3;
}
__attribute__((noinline)) void announce(void) { puts("five"); }
__attribute__((noinline)) int hidden(int x) {
    if (x == 5) announce();
    else puts("five");
    return x + 4;
}
__attribute__((noinline)) int formats(int x) {
    if (x == 5) printf("at %p", (void *)"secret");
    else printf("got %d %s", x, "treasure");
    return x + 6;
}
__attribute__((noinline)) long wide(int x) { return x == 5 ? 0x100000001L : 2; }
__attribute__((noinline)) int letters(int x) {
    if (x == 5) printf("%c%c%c%c", 'f', 'i', 'v', 'e');
    else if (x == 6) { putchar('s'); putchar('i'); putchar('x'); }
    else if (x == 7) { fputs("sev", stdout); fputs("en", stdout); }
    else { puts("five"); puts("six"); puts("seven"); }
    return x + 7;
}
__attribute__((noinline)) int below(int x) { return x < 0 ? 1 : 0; }

int main(int argc, char **argv) {
    guard(argc);
    return big(argc) + same(argv[0]) + plain(argc) + looks(argv[0], argc) + helper(argc) + fails(argc) + hidden(argc) + formats(argc) + (int)wide(argc) + letters(argc) + below(argc);
}
