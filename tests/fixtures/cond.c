/* Branches whose direction a claim can get backwards: tests/test_claimcheck3.py. */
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

int main(int argc, char **argv) {
    guard(argc);
    return big(argc) + same(argv[0]) + plain(argc) + looks(argv[0], argc);
}
