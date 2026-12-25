/* The library as compare_fuzz_calls.py has it: every call is written down, and what it gives back hangs on a seed.
   FA and FB are two versions of `long f(int fd, char *p, char *q, void *fp)`; main says on which seed they differ. */
#include <errno.h>
#include <setjmp.h>
#include <signal.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static char LOG[1 << 16], HEAP[64][256], ERRB[64], ENVB[64];
static int len, step, blocks;
static unsigned long seed;
static jmp_buf out;
static sigjmp_buf crashed;
static int counter;
static char gbuf[64];

static unsigned long rnd(int salt) {
  unsigned long x = seed * 0x9E3779B97F4A7C15ul + step * 1000003ul + salt * 7919ul;
  x ^= x >> 31; x *= 0xBF58476D1CE4E5B9ul; x ^= x >> 27; x *= 0x94D049BB133111EBul;
  return x ^ x >> 31;
}
static void say(const char *f, ...) {
  va_list a; va_start(a, f);
  len += vsnprintf(LOG + len, len < 60000 ? 4000 : 0, f, a);
  va_end(a);
}
static void bytes(const void *p, long n) { for (long i = 0; i < n; i++) say("%02x", ((const unsigned char *)p)[i]); }
static long some(void) { static const long v[] = {-1, 0, 3, 7, 4, 1, 5, 120}; return v[rnd(1) % 8]; }
static long done(long r) { if (r < 0) errno = 1 + rnd(9) % 30; return r; }
static long yes_or_no(void) { return done(-(long)(rnd(1) % 2)); }
#define CALL(...) (step++, say("|" __VA_ARGS__))

static int K_open(const char *p, int fl, ...) {
  va_list a; va_start(a, fl); int m = va_arg(a, int); va_end(a);
  CALL("open %s %x %o", p, fl, fl & 0x40 ? m : 0); return done(some());
}
static long K_read(int fd, void *b, size_t n) {
  CALL("read %d %zu", fd, n); long r = (long)(rnd(1) % (n + 2)) - 1;
  for (long i = 0; i < r; i++) ((char *)b)[i] = rnd(20 + i) % 3 ? 'a' + rnd(20 + i) % 26 : 0;
  return done(r);
}
static long K_write(int fd, const void *b, size_t n) { CALL("write %d %zu ", fd, n); bytes(b, n); return done((long)(rnd(1) % (n + 2)) - 1); }
static int K_close(int fd) { CALL("close %d", fd); return yes_or_no(); }
static void *K_malloc(size_t n) {
  if ((seed + blocks) % 4 == 0) { errno = ENOMEM; return 0; }
  char *r = HEAP[blocks++]; for (int i = 0; i < 256; i++) r[i] = rnd(30 + i); return r;
}
static void K_free(void *p) { if (p) memset(p, 0xDD, 16); }
static char *K_strdup(const char *s) { if ((seed + blocks) % 4 == 0) { errno = ENOMEM; return 0; } return strcpy(HEAP[blocks++], s); }
static char *K_getenv(const char *s) { (void)s; return seed % 3 ? ENVB : 0; }
static char *K_strerror(int e) { sprintf(ERRB, "err%d", e); return ERRB; }
static int K_puts(const char *s) { CALL("P%s\n", s); return strlen(s) + 1; }
static int K_putchar(int c) { CALL("P%c", c); return c & 255; }
static int K_printf(const char *f, ...) {
  char t[2000]; va_list a; va_start(a, f); int n = vsnprintf(t, 2000, f, a); va_end(a); CALL("P%s", t); return n;
}
static int K_fprintf(void *fp, const char *f, ...) {
  char t[2000]; va_list a; va_start(a, f); int n = vsnprintf(t, 2000, f, a); va_end(a); (void)fp; CALL("F%s", t); return n;
}
static int K_fputs(const char *s, void *fp) { (void)fp; CALL("F%s", s); return 1; }
static int K_stat(const char *p, void *b) {
  CALL("stat %s", p); long r = -(long)(rnd(1) % 2);
  if (!r) for (int i = 0; i < 18; i++) ((long *)b)[i] = rnd(20 + i);
  return done(r);
}
static int K_getpid(void) { CALL("getpid"); return 77; }
static void K_exit(int c) { CALL("exit %d", c); longjmp(out, 1); }
static char *K_fgets(char *b, int n, void *fp) {
  (void)fp; CALL("fgets %d", n); if (rnd(1) % 3 == 0) return 0;
  int r = 1 + rnd(2) % (n - 1);
  for (int i = 0; i < r; i++) b[i] = rnd(20 + i) % 5 ? 'a' + rnd(20 + i) % 26 : 'x';
  b[r] = 0; return b;
}
static int K_unlink(const char *p) { CALL("unlink %s", p); return yes_or_no(); }
static char *K_getcwd(char *b, size_t n) { CALL("getcwd %zu", n); if (rnd(1) % 3 == 0) { errno = ERANGE; return 0; } return strcpy(b, rnd(2) % 2 ? "/" : "/ab"); }
static int K_snprintf(char *b, size_t n, const char *f, ...) {
  va_list a; va_start(a, f); int r = vsnprintf(b, n, f, a); va_end(a); CALL("snprintf"); bytes(b, r + 1 < (long)n ? r + 1 : (long)n); return r;
}

#define open K_open
#define read K_read
#define write K_write
#define close K_close
#define malloc K_malloc
#define free K_free
#define strdup K_strdup
#define getenv K_getenv
#define strerror K_strerror
#define puts K_puts
#define putchar K_putchar
#define printf K_printf
#define fprintf K_fprintf
#define fputs K_fputs
#define stat K_stat
#define getpid K_getpid
#define exit K_exit
#define fgets K_fgets
#define unlink K_unlink
#define getcwd K_getcwd
#define snprintf K_snprintf
static long fa(int fd, char *p, char *q, void *fp) { FA }
static long fb(int fd, char *p, char *q, void *fp) { FB }
#undef printf

static void crash(int s) { siglongjmp(crashed, s); }

static int run(long (*f)(int, char *, char *, void *), unsigned long s, char *log, char *mem) {
  static char p[64], q[64];
  volatile long r = 0;
  seed = s; step = 500; len = blocks = 0;
  for (int i = 0; i < 64; i++) {
    p[i] = "x-a12b :0x"[rnd(100 + i) % 10]; q[i] = rnd(200 + i); gbuf[i] = rnd(300 + i); ENVB[i] = 'a' + i % 26;
  }
  p[rnd(1) % 8] = ENVB[5] = q[63] = gbuf[63] = 0; counter = rnd(3); errno = rnd(4) % 40;
  int fd = rnd(5) % 2 ? rnd(6) % 9 : (int)rnd(7), ended = 0;
  step = 0;
  if (sigsetjmp(crashed, 1)) return 1;
  if (setjmp(out)) ended = 1; else r = f(fd, p, q, LOG);
  int e = errno;
  say("|%s %ld errno %d", ended ? "ends" : "returns", r, e);
  memcpy(log, LOG, len + 1);
  memcpy(mem, p, 64); memcpy(mem + 64, q, 64); memcpy(mem + 128, gbuf, 64); memcpy(mem + 192, &counter, 4);
  return 0;
}

int main(void) {
  static char a[1 << 17], b[1 << 17], m[200], n[200];
  signal(SIGSEGV, crash); signal(SIGBUS, crash);
  for (unsigned long s = 1; s < 6000; s++) {
    if (run(fa, s, a, m)) continue;
    int c = run(fb, s, b, n);
    if (c || strcmp(a, b) || memcmp(m, n, 196)) {
      printf("seed %lu%s\nA %.400s\nB %.400s\nmemory %s\n", s, c ? " crashes" : "", a, b, memcmp(m, n, 196) ? "differs" : "is the same");
      return 3;
    }
  }
  return 0;
}
