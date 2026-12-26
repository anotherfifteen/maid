"""Random C functions that call the library, for compare.py: compare_fuzz.py's other half. Each is a few statements
drawn from a list, compiled as "the original", and compared with its own source or with a copy in which two
statements are swapped, or one is left out or replaced. What compare calls verified is then run on this machine
beside the original, with a library that writes down each call (fixtures/calls.c):

- the same source must never be said to differ (it may be said that it may: compilers leave calls out);
- a changed copy that the processor tells apart must never be called verified.

    python tests/compare_fuzz_calls.py 0 500      # seeds 0 to 499, in four processes
"""

from __future__ import annotations

import os
import random
import subprocess
import sys
import tempfile
import time
from collections import Counter

from maid import compare
from maid.binary import open_binary

HERE = os.path.dirname(os.path.abspath(__file__))
HEAD = """long read(int, void *, size_t); long write(int, const void *, size_t); int open(const char *, int, ...); int close(int);
void *malloc(size_t); void free(void *); char *strdup(const char *); char *getenv(const char *); char *strerror(int);
int puts(const char *); int putchar(int); int printf(const char *, ...); int fprintf(void *, const char *, ...); int fputs(const char *, void *);
int stat(const char *, void *); int getpid(void); void exit(int) __attribute__((noreturn)); char *fgets(char *, int, void *);
int unlink(const char *); char *getcwd(char *, size_t); int snprintf(char *, size_t, const char *, ...); size_t strlen(const char *);
void *memcpy(void *, const void *, size_t); void *memmove(void *, const void *, size_t); void *memset(void *, int, size_t); int atoi(const char *);
char *strchr(const char *, int); char *strrchr(const char *, int); long strtol(const char *, char **, int); int *__errno_location(void);
"""
START = "char b[8]; long s[18]; char *r = 0; int v = fd; long n = 0; int e = 0; b[0] = 1; b[1] = 2; b[2] = 3; b[3] = 0; s[3] = 0; q[7] = 0;"
STEPS = """v = open(p, 0);@v = open(p, 0x241, 0644);@n = read(fd, b, 8);@n = read(fd, q, 4);@n = read(fd, gbuf, 4);@n = write(fd, b, 4);
n = write(fd, q, v & 3);@close(fd);@v = close(v);@b[0] = v;@b[0] = 'x';@b[1] = q[1];@b[n & 3] = 2;@q[0] = v;@q[0] = 'x';@q[1] = b[0];
q[v & 3] = 1;@q[2]++;@counter = v;@counter++;@v += counter;@v = b[2];@v ^= q[0];@v += b[v & 3];@gbuf[1] = q[3];@v += gbuf[1];
r = malloc(16); if (!r) return -1; r[0] = v; r[1] = 0;@if (r) r[2] = v;@if (r) v = r[0];@if (r) v ^= r[1];@if (r) *r = 0;@free(r); r = 0;@free(r);
r = strdup(p); if (!r) return -2;@r = strdup(q);@r = getenv("X");@r = q;@r = b + 1;@r = gbuf;@if (r == b) v = 5;@if (r && *r) return 9;
printf("%d\\n", v);@printf("%s\\n", p);@printf("%s\\n", q);@printf("%s\\n", gbuf);@puts(p);@puts(q);@puts(gbuf);@puts("done");@printf("done\\n");@putchar(v);
memcpy(b, q, 4);@memcpy(q, p, 4);@memmove(q, p, 4);@memcpy(gbuf, q, 4);@memset(b, 0, 8);@memset(q, v, 4);@ERRNO = 0;@v = ERRNO;@e = ERRNO;@ERRNO = e;
n = strtol(p, &r, 10);@n = strtol(q, 0, 0);@v = stat(p, s);@v += s[3];@if (v < 0) return -1;@if (n < 0) return -3;@if (n == 4) v = 1;
if (v > 3) { puts("big"); return 3; }@v = snprintf(b, 8, "%d", v);@v = snprintf(b, 8, "%s", q);@v = snprintf(q, 6, "%d", v);@r = strchr(p, 'x');
r = strchr(b, 'x');@r = strchr(q, 'x');@r = strrchr(b, 'x');@r = strrchr(q, 'x');@v = strlen(q);@v = strlen(b);@v = atoi(p);@v = getpid();@exit(v);
if (v == 7) exit(1);@r = fgets(b, 8, fp);@r = fgets(q, 4, fp);@fputs(p, fp);@fputs(q, fp);@fprintf(fp, "%s", p);@fprintf(fp, "%s", q);@unlink(p);
r = getcwd(b, 8);@p++;@q++;@v = p[0];@if (p[0] == '-') p++;@r = strerror(v);""".replace("\n", "@").split("@")
RESULTS = "v@n@v + n@b[0]@b[1] + v@q[0]@v ^ b[2]@0@s[3]@ERRNO".split("@")


def _body(steps: list[str], result: str, errno: str = "(*__errno_location())") -> str:
    return " ".join([START, *steps, f"return {result};"]).replace("ERRNO", errno)


def native(folder: str, one: str, two: str) -> str:
    """An input on which the two do different things on this machine, in words, or "". """
    one, two = (s.replace("b[0] = 1;", "memset(b, 0, 8); b[0] = 1;", 1) for s in (one, two))  # what nobody set is no difference
    subprocess.run(["gcc", "-O0", "-w", "-fno-builtin", "-o", folder + "/n", f"-DFA={one}", f"-DFB={two}", HERE + "/fixtures/calls.c"], check=True)
    try:
        p = subprocess.run([folder + "/n"], capture_output=True, timeout=30)
    except subprocess.TimeoutExpired:
        return ""
    return "" if p.returncode == 0 else p.stdout.decode("latin-1") or f"exit status {p.returncode}"


def one(seed: int, seconds: float = 1.5) -> tuple[str, str, str]:
    """(verdict, what is wrong with it, the source and what compare said). Wrong is "" when nothing is."""
    rng = random.Random(seed)
    steps, result = [rng.choice(STEPS) for _ in range(rng.randrange(2, 7))], rng.choice(RESULTS)
    other, k, i = list(steps), rng.random(), rng.randrange(len(steps) - 1)
    if k < .4:
        other[i], other[i + 1] = other[i + 1], other[i]
    elif k < .6:
        del other[i]
    elif k < .75:
        other[i] = rng.choice(STEPS)
    changed = other != steps
    level, cc = rng.choice(["-O0", "-O1", "-O2", "-O2", "-O3", "-Os"]), rng.choice(["gcc", "gcc", "clang"])
    head = "long f(int fd, char *p, char *q, void *fp)"
    with tempfile.TemporaryDirectory(prefix="cmpcalls-") as d:
        with open(d + "/a.c", "w") as f:
            f.write(f"{compare.rebuilt.PRELUDE}\n{HEAD}int counter; char gbuf[64] = \"seed\";\n"
                    f"__attribute__((noinline)) {head} {{ {_body(steps, result)} }}\nint main(void) {{ return 0; }}\n")
        try:
            subprocess.run([cc, "-march=x86-64", level, "-std=gnu11", "-w", "-o", d + "/a", d + "/a.c"], check=True, capture_output=True)
        except FileNotFoundError:
            return "no compiler", "", ""
        b = open_binary(d + "/a")
        lo, size = next((a, n) for a, (name, n) in b.symbols.items() if name == "f")
        r = compare.compare(b, lo, lo + size, f"{HEAD}extern int counter; extern char gbuf[64];\n{head} {{ {_body(other, result)} }}", seconds=seconds)
        wrong = "; ".join(w for w in r.why_not if "fault in maid" in w)
        if not changed and r.kind == compare.DIFFERS:
            wrong = "the same source is said to differ"
        elif changed and r.kind == compare.VERIFIED:
            # compilers leave out malloc and strdup where nobody uses the block: then the program is not what its source says
            kept = {name.split("@")[0] for name in b.imports}
            if all(name in kept for name in ("malloc", "strdup") if any(name in s for s in steps)):
                seen = native(d, _body(steps, result, "errno"), _body(other, result, "errno"))
                wrong = seen and f"called verified, and the processor says otherwise: {seen}"
    return r.kind + (" (changed)" if changed else " (same source)"), wrong, "\n".join([f"{cc} {level}", " ".join([*steps, result]), " ".join(other), *r.lines()])


def main(lo: int, hi: int) -> int:
    from concurrent.futures import ProcessPoolExecutor
    t0, counts, bad = time.time(), Counter(), 0
    with ProcessPoolExecutor(4) as pool:
        for seed, (kind, wrong, text) in zip(range(lo, hi), pool.map(one, range(lo, hi))):
            counts[kind] += 1
            if wrong:
                bad += 1
                print(f"seed {seed}: {kind}: {wrong}\n{text}\n", flush=True)
    print("\n".join(f"{n:6} {k}" for k, n in sorted(counts.items())))
    print(f"{hi - lo} functions, {bad} wrong, {time.time() - t0:.0f}s")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main(int(sys.argv[1]), int(sys.argv[2])))
