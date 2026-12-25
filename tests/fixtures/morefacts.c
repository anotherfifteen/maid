/* Code for tests/test_morefacts.py: each function holds one thing `maid run --facts more` names.
   Built with -O2 so that tail() ends in a jump and die() is seen never to return. */
#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#define NOINLINE __attribute__((noinline))

int counter;
char *name;
char verbose;
long limit = 123456789;  /* not a value that could be read as a code address */
int divisor = 7;
static volatile int got_signal;

NOINLINE void die(const char *msg) { fputs(msg, stderr); exit(2); }
NOINLINE void *xmalloc(size_t n) { void *p = malloc(n); if (!p) die("out of memory\n"); return p; }
NOINLINE int no_args(void) { counter++; return counter * 2; }
NOINLINE int two(int a, int b) { return a * 3 + b; }
NOINLINE int tail(int a) { counter += 5; return two(a, 7); }
NOINLINE int three(char *dst, const char *src, int n) { dst[n] = src[0]; return n; }
static void on_signal(int s) { got_signal = s; }
NOINLINE void setup(void) { signal(SIGINT, on_signal); signal(SIGPIPE, SIG_IGN); }
NOINLINE int interrupted(void) { return errno == EINTR; }
NOINLINE int would_block(void) { return errno == EAGAIN; }
NOINLINE int is_dir(const char *path) { struct stat st; if (lstat(path, &st)) return -1; return S_ISDIR(st.st_mode); }
NOINLINE int count_spaces(const char *s) { int n = 0; for (; *s; s++) if (isspace((unsigned char)*s)) n++; return n; }
NOINLINE int is_quote(const char *s) { return s[0] == '\''; }
NOINLINE void stop_child(int pid) { kill(pid, SIGTSTP); write(2, "stopped\n", 8); }
NOINLINE int open_log(const char *path) { return open(path, O_WRONLY | O_CREAT | O_APPEND, 0644); }
NOINLINE int straight(int a) { if (a > 3) return a + verbose; return a - 1; }
NOINLINE int first_of_name(void) { return name ? name[0] : 0; }
NOINLINE long get_limit(void) { return limit; }
int (*hook)(int, int) = two;
NOINLINE void spin(void) { for (;;) counter++; }
NOINLINE void serve(int n) { if (n) spin(); }
NOINLINE int through_hook(int a) { return hook(a, 2) + counter / divisor; }
char line[64];
NOINLINE int fill(void) { line[0] = 1; return (int)read(0, line, sizeof line); }
NOINLINE long seven(long a, long b, long c, long d, long e, long f, long g) { return a + b + c + d + e + f + g + counter; }
NOINLINE long wrap7(long x) { return seven(1, 2, 3, 4, 5, 6, x); }
int flag;
int *alias = &flag;
NOINLINE void set_flag(void) { flag = 1; }
NOINLINE void set_alias(void) { *alias = 2; }
long wide;
NOINLINE void wide_zero(void) { wide = 0; }
NOINLINE void wide_byte(void) { ((unsigned char *)&wide)[1] = 2; }
NOINLINE long wide_get(void) { return wide; }
NOINLINE long ident(long x) { return x + counter; }
NOINLINE long low_byte(long x) { return ident((x & ~255L) | 1); }
NOINLINE int is_upper(int c) { return isupper(c) != 0; }
NOINLINE int open_as(const char *p, int flags, int mode) { return open(p, flags, mode); }
NOINLINE int open_read(const char *p) { return open(p, O_RDONLY); }
static NOINLINE void bump(void) { counter++; }
NOINLINE int after_call(int x) { bump(); return x + 1; }
NOINLINE int depth(int n) { return n <= 0 ? 0 : 1 + depth(n - 1) + counter; }
NOINLINE int ignores(int a, int b) { return counter + 1; }
NOINLINE int first_only(int a, int b) { return a + counter; }

int main(int argc, char **argv) {
    setup();
    verbose = argc > 2;
    name = argc > 1 ? argv[1] : 0;
    char *buf = xmalloc(64);
    int n = no_args() + tail(argc) + three(buf, "x", 3) + interrupted() + would_block() + is_dir(".")
        + count_spaces(argv[0]) + is_quote(argv[0]) + straight(argc) + first_of_name() + (int)get_limit()
        + (int)wrap7(argc) + (set_flag(), set_alias(), flag) + (wide_zero(), wide_byte(), (int)wide_get()) + (int)low_byte(argc) + fill() + is_upper(argc) + open_as("/dev/null", O_RDONLY, 0) + open_read("/dev/null") + through_hook(argc) + after_call(argc) + depth(argc) + ignores(5, 7) + first_only(argc, 9);
    stop_child(getpid());
    n += open_log("/dev/null");
    if (got_signal) die("signal\n");
    return n & 0x7f;
}
