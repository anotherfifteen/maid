/* Values that leave a loop: what a contract says a function returns after one.
 * Each function is one of the shapes a result takes: a count, a sum, the first place that matches, a pointer
 * that moved on, a count that stops at a bound, a value that several ways out of the loop bring, and a flag. */
#include <stddef.h>

struct node {
    struct node *next;
    int v;
};

struct entry {
    char name[108];
    int key;
    int value;
};

/* a count: one for each time round */
int count_nodes(const struct node *p) {
    int n = 0;
    while (p) {
        n++;
        p = p->next;
    }
    return n;
}

/* a sum: what is added each time round */
long sum_ints(const int *a, long n) {
    long s = 0;
    for (long i = 0; i < n; i++)
        s += a[i];
    return s;
}

/* the first index that matches, or -1 */
long first_index(const char *s, int c) {
    for (long i = 0; s[i]; i++)
        if (s[i] == c)
            return i;
    return -1;
}

/* a pointer that moves on by the size of an entry: the entry found, or none */
struct entry *find_entry(struct entry *t, int n, int key) {
    for (int i = 0; i < n; i++)
        if (t[i].key == key)
            return &t[i];
    return NULL;
}

/* the first place that does not match */
const char *skip_spaces(const char *s) {
    while (*s == ' ')
        s++;
    return s;
}

/* the end of what was copied: two ways out of the loop, and a way past it */
char *copy_until(char *d, const char *s, char *end) {
    while (d < end && *s)
        *d++ = *s++;
    if (d < end)
        *d = 0;
    return d;
}

/* a count that stops at a bound */
unsigned run_length(const unsigned char *p) {
    unsigned n = 0;
    while (n < 255 && p[n] == p[0])
        n++;
    return n;
}

/* a count that runs to its end: n when n is more than 0, else 0 */
int fill_upto(int *out, int n) {
    int i;
    for (i = 0; i < n; i++)
        out[i] = i;
    return i;
}

/* what the last matching time round left, or what it began with */
int last_positive(const int *a, int n, int dflt) {
    int r = dflt;
    for (int i = 0; i < n; i++)
        if (a[i] > 0)
            r = a[i];
    return r;
}

/* a flag: 0 or 1 by whichever time round set it, and nothing of it is a time round off */
int hits;
int has_key(const struct entry *t, int n, int key) {
    int found = 0;
    for (int i = 0; i < n; i++)
        if (t[i].key == key) {
            found = 1;
            hits++;
        }
    return found;
}

/* a value that eight ways bring to one place: its line lists all eight */
int k1(void);
int k2(void);
int k3(void);
int k4(void);
int k5(void);
int k6(void);
int k7(void);
int k8(void);
int total;
int one_of_eight(int which) {
    int r;
    switch (which) {
    case 1: r = k1(); break;
    case 2: r = k2(); break;
    case 3: r = k3(); break;
    case 4: r = k4(); break;
    case 5: r = k5(); break;
    case 6: r = k6(); break;
    case 7: r = k7(); break;
    default: r = k8();
    }
    total += r;
    return r ^ which;
}

/* a count down to nothing: how many digits a number has */
int digits(unsigned v) {
    int n = 1;
    while (v >= 10) {
        v /= 10;
        n++;
    }
    return n;
}

/* a word read into a buffer: one of three letters ends it, and a blank goes on to the next. That a letter was one the
   switch lists does not end the word, so its end is not "the first for which" that holds */
int next_letter(void);
int marks;
char *read_word(char *to, int c) {
    for (;;) {
        switch (c) {
        case ' ': case '\t': case '\n': case '\r':
            do c = next_letter(); while (c <= ' ' && c > 0);
            if (c == '#')
                marks++;
            break;
        case '(': case ';':
            marks = c;
            /* fall through */
        case -1:
            if (to[-1] == '_')
                to--;
            *to = 0;
            return to;
        }
        *to++ = c;
        c = next_letter();
    }
}
