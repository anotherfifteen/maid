/* A command line read by functions of the program's own: one returns an option's value, one says whether a word
   starts with a name and steps over it. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int limit, threads = 1, level = 3, odd;
static char *order;

__attribute__((noinline)) static char *value_of(char **argv, int i, int *next, const char *name) {
    size_t n = strlen(name);
    if (strncmp(name, argv[i], n))
        return NULL;
    if (argv[i][n] == '=')
        return argv[i] + n + 1;
    if (argv[*next] == NULL) {
        fprintf(stderr, "no value for %s\n", name);
        exit(1);
    }
    return argv[(*next)++];
}

__attribute__((noinline)) static int starts(char **word, const char *name) {
    size_t n = strlen(name);
    int same = !strncmp(*word, name, n);
    if (same)
        *word += n;
    return same;
}

__attribute__((noinline)) static int begins(const char *word, const char *name) {
    return strncmp(word, name, strlen(name)) == 0;
}

/* 2 when it is not there, so that "something" does not mean yes */
__attribute__((noinline)) static int unlike(const char *word, const char *name) {
    return strcmp(word, name) == 0 ? 1 : 2;
}

static void usage(void) {
    fputs("usage: helper [options]\n"
          "  --limit #  stop after # lines\n"
          "  --time <f> show times as <f> says\n"
          "  --sort X   sort by X\n"
          "  --threads=N  how many at once\n"
          "  --level=N    how hard to try\n", stdout);
}

int main(int argc, char **argv) {
    for (int i = 1, next = 2; i < argc; i = next++) {
        char *v, *word = argv[i];
        if ((v = value_of(argv, i, &next, "--limit")) != NULL) {
            limit = atoi(v);
            continue;
        }
        if ((v = value_of(argv, i, &next, "--sort")) != NULL) {
            order = v;
            continue;
        }
        if (starts(&word, "--threads=")) {
            threads = atoi(word);
            continue;
        }
        if (starts(&word, "--level=")) {
            level = atoi(word);
            continue;
        }
        if (begins(argv[i], "--verb")) { /* --verbose too, and the help does not say so */
            odd += 2;
            continue;
        }
        if (begins(argv[i], "--loud")) {
            odd += 3;
            continue;
        }
        if (unlike(argv[i], "--odd") && argv[i][0] == '+') {
            odd++;
            continue;
        }
        usage();
        return 2;
    }
    if (order != NULL)
        printf("by %s\n", order);
    printf("%d %d %d %d\n", limit, threads, level, odd);
    return 0;
}
