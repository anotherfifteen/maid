"""What compare.py knows of calls that leave the program: which of them say the same thing in other words,
which numbers they can give back, and how much of a local buffer they look at."""

from __future__ import annotations

import re
import string

from . import libsigs
from . import symex as sx
from .lockops import Half
from .fills import FILLS, FIXED, vain
from .lockstep import CHANGES, COUNTS, FILES, HIGHEST, LOWEST, POINTER_CALL, ZERO, Event, World
from .symex import S, X

# arguments that are an int, as the C library's headers have it: the upper half of their register is whatever it was
_INTS = {name: tuple(map(int, which)) for which, names in {
    "0": """_Exit _exit abs accept alarm btowc clock_gettime close confstr dprintf dup epoll_create epoll_create1 err errx exit fchdir fdatasync
fdopen ffs fputc fputc_unlocked fputwc fstat fstat64 fstatfs fsync ftruncate ftruncate64 futimens gai_strerror getgrgid getopt getopt_long
getopt_long_only getpeername getpwuid getrlimit getrlimit64 getrusage getsockname grantpt htonl inet_pton inotify_init1 ioctl isalnum isalpha isatty
isblank iscntrl isdigit isgraph islower isprint ispunct isspace isupper iswalnum iswalpha iswcntrl iswdigit iswlower iswprint iswpunct iswspace
iswupper isxdigit nice nl_langinfo ntohl posix_openpt prctl pread pread64 pselect pthread_sigmask ptsname putc putc_unlocked putchar
putchar_unlocked pwrite pwrite64 quick_exit raise read regerror sched_getaffinity select semop setegid seteuid setgid setlocale setrlimit setuid
sigaction signal sigprocmask sleep srand srandom strerror strerror_r strsignal sysconf syslog tcgetattr tcgetpgrp tolower toupper towlower towupper
ttyname umask ungetc unlockpt usleep vdprintf verr verrx vsyslog wctob wcwidth write""",
    "1": """__overflow __sigsetjmp _longjmp access chmod creat creat64 dlopen eaccess euidaccess fgets fgets_unlocked fts_open glob index
initgroups longjmp memchr memrchr memset mkdir mkfifo mknod mkostemp pathconf pipe2 rawmemchr rindex sigaddset sigdelset sigismember siglongjmp
strchr strchrnul strrchr wait3 wcrtomb wctomb""",
    "01": """daemon dup2 error eventfd fallocate fchmod fcntl fcntl64 flock fpathconf getpriority inotify_rm_watch kill killpg listen setpgid shmctl
shutdown tcflush tcsetattr tcsetpgrp""",
    "2": """dcgettext fnmatch fseek fseeko fseeko64 fts_set getdelim getrandom memccpy mprotect msync poll regcomp setenv setvbuf strtoimax strtol
strtoll strtoul strtoull strtoumax""",
    "02": "bind connect inotify_add_watch lseek lseek64 readv recvmsg sendmsg shmat shmget unlinkat wait4 waitpid writev",
    "012": "dup3 epoll_ctl fchown getsockopt semctl semget setpriority socket socketpair",
    "03": "accept4 inet_ntop posix_fadvise posix_fadvise64 recv recvfrom send utimensat",
    "12": "chown gethostbyaddr lchown open open64 openlog",
    "023": "epoll_wait openat openat64 statx",
    "4": "dcngettext regexec setxattr",
    "234": "mmap mmap64",
    "0124": "setsockopt",
    "025": "splice",
    "035": "sendto",
}.items() for name in names.split()}
# and one of which less counts (which, how many bits): a character is a char to these (to ungetc, -1 is none), and a mode has twelve bits
_LESS = {**dict.fromkeys("putchar fputc putchar_unlocked fputc_unlocked putc_unlocked _exit _Exit".split(), (0, 8)),
         **dict.fromkeys("strchr strrchr strchrnul memchr memrchr rawmemchr index rindex".split(), (1, 8)), "htons": (0, 16), "ntohs": (0, 16), "umask": (0, 9),
         **dict.fromkeys("chmod fchmod mkdir creat".split(), (1, 12)), "open": (2, 12), "openat": (3, 12)}
_POINTERS = frozenset("malloc calloc realloc strdup strndup fopen fdopen opendir popen getenv tmpfile".split())
# their pointer arguments are text, read up to its end
_TEXTS = frozenset("""puts fputs strlen strcmp strncmp strcasecmp strncasecmp strchr strrchr strstr strspn strcspn strpbrk atoi atol atof strtol strtoul strtod fopen open
creat access unlink remove chdir mkdir rmdir getenv setenv unsetenv strdup perror system popen opendir printf fprintf rename chmod execl execlp execle""".split())
_READS = {"write": (1, (2,)), "send": (1, (2,)), "pwrite": (1, (2,)), "sendto": (1, (2,)), "fwrite": (0, (1, 2))}

# Compilers turn a loop into strlen and strcmp into a few compares, so the two sides may name the same work
# differently. Then these stand in for the library on both sides (compare.compare), byte by byte.
_MODELS = {
    "strlen": "unsigned long F(const char *s) { unsigned long n = 0; while (s[n]) n++; return n; }",
    "strnlen": "unsigned long F(const char *s, unsigned long m) { unsigned long n = 0; while (n < m && s[n]) n++; return n; }",
    "strcmp": "int F(const unsigned char *a, const unsigned char *b) { while (*a && *a == *b) a++, b++; return *a - *b; }",
    "strncmp": "int F(const unsigned char *a, const unsigned char *b, unsigned long n) "
               "{ for (; n; n--, a++, b++) { if (*a != *b) return *a - *b; if (!*a) return 0; } return 0; }",
    "memcmp": "int F(const unsigned char *a, const unsigned char *b, unsigned long n) "
              "{ for (; n; n--, a++, b++) if (*a != *b) return *a - *b; return 0; }",
    "strchr": "char *F(const char *s, int c) { for (;; s++) { if (*s == (char)c) return (char *)s; if (!*s) return 0; } }",
    "strrchr": "char *F(const char *s, int c) { const char *r = 0; for (;; s++) { if (*s == (char)c) r = s; if (!*s) return (char *)r; } }",
    "memchr": "void *F(const unsigned char *s, int c, unsigned long n) "
              "{ for (; n; n--, s++) if (*s == (unsigned char)c) return (void *)s; return 0; }",
    "strcpy": "char *F(char *d, const char *s) { unsigned long i = 0; do d[i] = s[i]; while (s[i++]); return d; }",
    "stpcpy": "char *F(char *d, const char *s) { while ((*d = *s)) d++, s++; return d; }",
    "strcat": "char *F(char *d, const char *s) { char *e = d; while (*e) e++; while ((*e++ = *s++)); return d; }",
    "strncpy": "char *F(char *d, const char *s, unsigned long n) "
               "{ unsigned long i = 0; for (; i < n && s[i]; i++) d[i] = s[i]; for (; i < n; i++) d[i] = 0; return d; }"}
_MODELS["bcmp"] = _MODELS["memcmp"]
MODELS = frozenset(_MODELS)
SIGN_ONLY = frozenset(("strcmp", "strncmp", "memcmp", "bcmp"))  # C says which side of zero, not which number
MODEL_PREFIX = "maid_model_"


def models() -> str:
    """The stand-ins as C, to be compiled with a reconstruction."""
    return "\n".join("__attribute__((used, noinline)) " + c.replace(" F(", f" {MODEL_PREFIX}{n}(").replace("*F(", f"*{MODEL_PREFIX}{n}(")
                     for n, c in _MODELS.items())


def _conversion(e: Event, k: int, view) -> tuple[int, bool]:
    """What the format says of argument k: (how many bits of it count, whether it is a text)."""
    f = libsigs.format_at(e.name)
    if f is not None and f < k < 6 and (text := _text(e.args[f], view)) is not None and libsigs.plain(t := text.decode("latin-1")):
        kinds = libsigs.conversion_widths(t)
        if k - f - 1 < len(kinds):
            return kinds[k - f - 1]
    return e.args[k].w, False


def width(e: Event, k: int, view) -> int:
    """How many bits of argument k count."""
    which, bits = _LESS.get(e.name, (None, 0))
    return bits if k == which else 32 if k in _INTS.get(e.name, ()) else _conversion(e, k, view)[0]


def _text(x: X, view) -> bytes | None:
    return view.text(x.a[0]) if x.op == "c" else None


def printed(e: Event, view) -> tuple | None:
    """What a call prints, in a form that is the same for the ways a compiler has of writing it: (where to,
    "text", bytes), or (where to, "string" or "line" or "char", what). None for anything else."""
    def to(x: X):
        return view.standard.get(x.a[0], x) if x.op == "s" else x

    a, out = e.args, "stdout"
    if e.name == "puts":
        t = _text(a[0], view)
        return (out, "line", a[0]) if t is None else (out, "text", t + b"\n")
    if e.name == "putchar":
        return (out, "text", bytes([a[0].a[0] & 0xFF])) if a[0].op == "c" else (out, "char", sx.trunc(a[0], 8))
    if e.name in ("fputs", "fputc"):
        out = to(a[1])
        if e.name == "fputc":
            return (out, "text", bytes([a[0].a[0] & 0xFF])) if a[0].op == "c" else (out, "char", sx.trunc(a[0], 8))
        t = _text(a[0], view)
        return (out, "string", a[0]) if t is None else (out, "text", t)
    if e.name == "fwrite":
        t = _text(a[0], view)
        n = a[1].a[0] * a[2].a[0] if a[1].op == a[2].op == "c" else -1
        return (to(a[3]), "text", t) if t is not None and n == len(t) else None
    if e.name in ("printf", "fprintf"):
        if e.name == "fprintf":
            out, a = to(a[0]), a[1:]
        t = _text(a[0], view)
        if t is None:
            return None
        if b"%" not in t:
            return out, "text", t
        kind = {b"%s": "string", b"%s\n": "line", b"%c": "char"}.get(t)
        if kind and len(a) > 1:
            s = _text(a[1], view) if kind != "char" else bytes([a[1].a[0] & 0xFF]) if a[1].op == "c" else None
            if s is not None:
                return out, "text", s + b"\n" * (kind == "line")
            return out, kind, sx.trunc(a[1], 8) if kind == "char" else a[1]
    return None


def same_constant(e: Event, k: int, x: X, y: X, view) -> bool:
    """Whether argument k of a call is the same to it, being a constant the compiler may have a copy of: the
    text up to its end, or as many bytes as the call reads."""
    if x.op != "c" or y.op != "c":
        return False
    p, q = _text(x, view), _text(y, view)
    if p is None or q is None:
        return False
    f = libsigs.format_at(e.name)
    if f is not None:
        return p == q and (k == f or _conversion(e, k, view)[1])
    if e.name in _TEXTS:
        return p == q
    where, sizes = _READS.get(e.name, (None, ()))
    if where != k or any(e.args[i].op != "c" for i in sizes):
        return False
    n = 1
    for i in sizes:
        n *= e.args[i].a[0]
    a, b = (view.constant(v.a[0], n) if n and view.section_for(v.a[0] + n - 1) else None for v in (x, y))
    return a is not None and a == b


# Library functions a compiler knows: it may put code of its own in their place, call another one, or leave out a
# call whose result nobody uses. A program that calls none of them may still have been written with them.
_REPLACED = frozenset("""abs labs llabs fabs fabsf sqrt sqrtf floor floorf ceil ceilf round roundf trunc truncf rint rintf fmin fmax copysign
pow hypot sprintf snprintf strstr strcat strncat strcpy strncpy stpcpy strcspn strspn strpbrk index rindex malloc calloc realloc strdup
strndup atoi atol atoll isdigit isalpha isalnum isspace isupper islower isxdigit isprint ispunct iscntrl isgraph isblank isascii toascii
toupper tolower ffs htonl htons ntohl ntohs strlen strnlen strcmp strncmp strcasecmp strncasecmp memcmp bcmp memchr memrchr strchr strrchr
atof wcslen strcoll getenv getc_unlocked putc_unlocked getchar_unlocked putchar_unlocked fputc_unlocked feof_unlocked ferror_unlocked""".split())


def compilers_doing(e: Event | None) -> str:
    """The name of a call the reconstruction makes and the program does not, when that says nothing of the source."""
    if e is None:
        return ""
    made = any(n.startswith("ret") and n.split(":")[-1] in ("malloc", "calloc", "strdup", "strndup") for n in e.args[0].syms()) \
        if e.name == "free" else False
    if e.name in ("strtol", "strtoul") and e.args[0].op == "c":
        return e.name  # clang works out what a constant text says
    return e.name if e.name in _REPLACED or e.name == "free" and (made or e.args[0].op == "c" and not e.args[0].a[0]) else ""


def say(e: Event, view) -> str:
    """The call, with the text it is given when that is a constant."""
    for x in e.args:
        t = _text(x, view)
        if t and x.a[0] > LOWEST:
            return f"{e.name} with {t[:60].decode('latin-1')!r}"
    return e.name


# what these give back hangs on the text they are given alone, and may be any number
_READERS = frozenset("strcmp strncmp strcasecmp strncasecmp memcmp bcmp atoi atol atoll strtol strtoul strtoll strtoull".split())
_LETTERS = {"isdigit": string.digits, "isupper": string.ascii_uppercase, "islower": string.ascii_lowercase, "isalpha": string.ascii_letters,
            "isalnum": string.ascii_letters + string.digits, "isspace": string.whitespace, "isxdigit": string.hexdigits,
            "ispunct": string.punctuation, "isblank": " \t", "isgraph": string.ascii_letters + string.digits + string.punctuation,
            "isprint": string.ascii_letters + string.digits + string.punctuation + " ", "iscntrl": "".join(map(chr, [*range(32), 127]))}
# struct stat on x86-64: offset, size, what the field can be
_STAT = {0: (8, 1 << 32), 8: (8, 1 << 48), 16: (8, 1 << 32), 24: (4, 1 << 16), 28: (4, 1 << 32), 32: (4, 1 << 32), 40: (8, 1 << 32),
         48: (8, 1 << 63), 56: (8, 1 << 31), 64: (8, 1 << 63), 72: (8, 1 << 40), 80: (8, 10 ** 9), 88: (8, 1 << 40), 96: (8, 10 ** 9),
         104: (8, 1 << 40), 112: (8, 10 ** 9)}


def _written(name: str, off: int, v: int, given: int) -> bool:
    """Whether the call, which gave back given, can have left these 8 bytes at off."""
    if name in ("stat", "lstat", "fstat") and not sx.signed(given, 32):
        here = [(k - off, *_STAT[k]) for k in _STAT if off <= k < off + 8]
        if not all((v >> 8 * k & sx.mask(8 * size)) < most for k, size, most in here):
            return False
        kind = v & 0xF000 if off == 24 else 0x8000
        return kind in (0x1000, 0x2000, 0x4000, 0x6000, 0x8000, 0xA000, 0xC000)
    return name in ("waitpid", "wait") and off == 0 and sx.signed(given, 32) > 0 and _status(v & 0xFFFFFFFF)


def _status(v: int) -> bool:
    """Whether wait can say this of how a process ended."""
    return not v & 0xFFFF00FF or 0 < v & 0x7F < 65 and not v >> 8 or v & 0xFF == 0x7F and 0 < v >> 8 < 65 or v == 0xFFFF


# they give back the same every time, until one of these is called
_STEADY = {**{n: CHANGES[n] for n in ("getenv", "secure_getenv", "__ctype_b_loc", "__ctype_tolower_loc", "__ctype_toupper_loc")},
           "getpid": {"fork"}, "getpagesize": set(), **dict.fromkeys(("getuid", "geteuid"), {"setuid"}), **dict.fromkeys(("getgid", "getegid"), {"setgid"})}
_BINARY = re.compile(rb"[ \t\n\v\f\r]*[+-]?0[bB][01]")
_NUMBER = re.compile(rb"[ \t\n\v\f\r]*([+-]?)(0[xX](?=[0-9a-fA-F]))?([0-9a-zA-Z]*)")


def _reads(name: str, args: list[int], view) -> int | None:
    """What a call says of the constant texts it is given; None when they are not constant, or it is something else."""
    a = view.text(args[0]) if args else None
    if a is None:
        return None
    if name in ("strcmp", "strncmp", "strcasecmp", "strncasecmp"):
        b = view.text(args[1])
        n = args[2] if name.startswith("strn") else 1 << 16
        a, b = ((t + b"\0")[:n] for t in (a, b)) if b is not None else (a, None)
        if b is None:
            return None
        a, b = (a.lower(), b.lower()) if "case" in name else (a, b)
        return (a > b) - (a < b)
    base = 10 if name in ("atoi", "atol") else sx.signed(args[2], 32) if name in ("strtol", "strtoul") else -1
    if base != 0 and not 2 <= base <= 36:
        return None
    sign, hexed, digits = _NUMBER.match(a).groups()
    if base == 0:
        base = 16 if hexed else 8 if digits[:1] == b"0" else 10
    if hexed and base != 16:
        digits = hexed + digits  # (where an x is a digit, or the end of the number)
    v = 0
    for c in digits.lower():
        d = c - 48 if c < 58 else c - 87
        if d >= base:
            break
        v = v * base + d
    if v >= 1 << (31 if name == "atoi" else 63):
        return None
    return -v if sign == b"-" else v


def _possible(name: str, v: int, args: list[int], view) -> bool:
    """Whether the call can give back v."""
    low, whole = sx.signed(v, 32), sx.signed(v, 64)
    if (only := vain(name, args, view.text)) is not None:
        return not (v ^ only[0]) & only[1]
    if name in ("strtol", "strtoul") and args[2] & 0xFFFF_FFFF in (0, 2) and _BINARY.match(view.text(args[0]) or b""):
        return False  # 2 for one strtol and 0 for another (lockstep.Event.binary)
    if name in _READERS and (says := _reads(name, args, view)) is not None:
        got = low if name not in ("atol", "strtol", "strtoul") else whole
        return (got > 0) - (got < 0) == says if name.startswith("str") and "cmp" in name else got == says
    if name == POINTER_CALL or name in ("getuid", "geteuid", "getgid", "getegid"):
        return True
    if name in ("dup2", "dup3"):
        return low in (-1, sx.signed(args[1], 32))
    if name in FILES:
        return -1 <= low < 1 << 20 and (name != "dup" or low != sx.signed(args[0], 32))
    if name in _POINTERS:
        return v == 0 or LOWEST <= v < HIGHEST and (v % 16 == 0 or not name.endswith("alloc"))
    if name in COUNTS:
        n = args[2] if len(args) > 2 else 0
        return -1 <= whole <= min(sx.signed(n, 64), 4095 if name == "readlink" else 0x7FFF_F000)  # (the most that Linux does at once)
    if name in ZERO:
        return low in (0, -1)
    if name in ("rand", "random"):
        return 0 <= low and (name == "rand" or whole == low)
    if name in _READERS:
        return True
    if name in _LETTERS:  # any number but 0 stands for yes
        c = sx.signed(args[0], 32)
        return -1 <= c < 256 and (c > 127 or bool(low) == (c >= 0 and chr(c) in _LETTERS[name]))
    if name == "lseek" and sx.signed(args[2], 32) == 0:  # from the start: to where it was told
        return whole in (-1, sx.signed(args[1], 64)) and (whole != -1 or low == -1)
    if name in ("lseek", "ftell", "clock"):
        return whole >= -1
    if name in ("getchar", "fgetc"):
        return -1 <= low <= 255
    if name in ("toupper", "tolower"):
        c = sx.signed(args[0], 32)
        up, down = (97, 65) if name == "toupper" else (65, 97)
        return low == c - up + down if up <= c < up + 26 else low == c
    if name in ("fgets", "getcwd"):
        return True  # any number but 0 stands for the buffer it was given (Run._import)
    if name == "fread":
        return v <= args[2]
    if name == "time":
        return 0 < whole < 1 << 40
    if name == "waitpid" and (low == 0 and not args[2] & 1 or 0 < sx.signed(args[0], 32) != low > 0):  # not told to come back at once; another process
        return False
    if name in ("wait", "waitpid", "fork"):
        return -1 <= low < 1 << 22 and (low or name != "wait")
    if name == "system":
        return low in (0, 1) if not args[0] else low == -1 or _status(low & 0xFFFFFFFF)
    return name in ("getpid", "getppid") and 0 < low < 1 << 22


def _failed(name: str, w: World, k: int) -> bool:
    """Whether call k gave back what says that it failed, and that errno says why."""
    if f"ret{k}:{name}" not in w.values:
        return False
    v = w.values[f"ret{k}:{name}"][0]
    if name in FILES or name in ZERO:
        return sx.signed(v, 32) == -1
    return sx.signed(v, 64) == -1 if name in COUNTS or name == "lseek" else name in _POINTERS and name != "getenv" and not v


def _told_elsewhere(w: World, events: list[Event], k: int, names) -> bool:
    """Whether something else here says what the text is that call k was given, so that not every result goes with it."""
    given = w.syms(*events[k - 1].args)
    for n in names:
        if n.startswith("["):
            if any(n.startswith((f"[{g}+", f"[{g}-")) for g in given) or n.startswith("[0x"):
                return True
        elif n.startswith(("ret", "out")) and ":" in n and (j := int(n[3:].split(":")[0])) != k and j <= len(events) \
                and given & w.syms(*events[j - 1].args):
            return True
    return False


def _changed(w: World, events: list[Event], k: int, name: str) -> bool:
    """Whether call k gave back something else than the same call did before, with nothing between them that changes it."""
    for j in range(k - 1, 0, -1):
        e = events[j - 1]
        if e.name in _STEADY[name] or e.name == POINTER_CALL:
            return False
        if e.name == name and [w.ev(x) for x in e.args] == [w.ev(x) for x in events[k - 1].args]:
            return f"ret{j}:{name}" in w.values and w.values[f"ret{j}:{name}"] != w.values.get(f"ret{k}:{name}")
    return False


def doubtful(w: World, events: list[Event], names, view) -> list[str]:
    """Of the symbols a difference needs, the results of calls that may never be what they are here."""
    out = []
    for n in sorted(names):
        inside = n.startswith("[")
        m = n[1:] if inside else n
        if not m.startswith(("ret", "out", "got")) or ":" not in m:
            continue
        if m.startswith("got"):
            out.append(n)
            continue
        k, name = m[3:].split(":", 1)
        name = name.split("+")[0]
        if name == "set errno":
            continue  # it may leave errno alone, and it may not
        if name == "errno":
            last = events[int(k) - 1]
            if _failed(last.name, w, int(k)) and 0 < w.ev(S(n, 32)) < 134:
                continue
        e = events[int(k) - 1] if int(k) <= len(events) else None
        got = (w.ev(S(n, 64)), 64) if m.startswith("ret") and not inside else w.values.get(f"ret{k}:{name}")
        can = e is not None and got is not None and _possible(name, got[0], [w.ev(x) for x in e.args], view)
        if can and not inside and m.startswith("ret") \
                and not (name in _READERS and _told_elsewhere(w, events, int(k), names)) and not (name in _STEADY and _changed(w, events, int(k), name)):
            continue
        if inside and name in ("malloc", "realloc", "getenv", POINTER_CALL):
            continue  # memory with anything in it
        if can and m.startswith("out") and not inside and _written(name, int(m.rsplit("+", 1)[1], 16), w.ev(S(n, 64)), got[0]):
            continue
        if can and m.startswith("out") and name in COUNTS and sx.signed(got[0], 64) > int(m.rsplit("+", 1)[1], 16):  # what it did not write is not looked at
            continue
        out.append(n)
    return out


def _alike(w: World, one, two) -> bool:
    """Whether two bytes that a call may have written over nothing are the same wherever it did."""
    while one and two and one[0] in w.maybe and two[0] in w.maybe:
        (c, new, one, *_), (d, also, two, *_) = w.maybe[one[0]], w.maybe[two[0]]
        if c is not d or new[0] is not also[0] or new[1] != also[1]:
            return False
    return not (one and one[0] in w.maybe or two and two[0] in w.maybe)


def same_local(w: World, p: Event, q: Event, k: int, check) -> bool:
    """Whether the call finds the same in the two local variables it is given the addresses of."""
    base = S("rsp0")
    x, y = (sx.apart(e.args[k], base) for e in (p, q))
    if x is None or y is None:
        return False
    if FILLS.get(p.name, FIXED.get(p.name, (None,)))[0] == k:
        return True  # it is only written to
    text = p.name in _TEXTS
    most = 1 << 12
    if not text:
        if _READS.get(p.name, (None,))[0] != k:
            return False
        most = 1
        for i in _READS[p.name][1]:
            if p.args[i].op != "c":
                return False
            most *= p.args[i].a[0]
        if most > 1 << 16:
            return False  # more than is looked at here
    for i in range(most):
        if x + i >= 0 or y + i >= 0:
            return False
        one, two = p.frame.get(x + i), q.frame.get(y + i)
        a, b = (None if c is None or any(n.startswith("?!") for n in w.syms(c[0])) else Half.byte(c) for c in (one, two))
        if a is None and b is None:
            if (one and one[0] in w.maybe or two and two[0] in w.maybe) and not _alike(w, one, two):
                return False
            continue  # never set on either side
        if a is None or b is None:
            return False
        if text and a.op == b.op == "c" and a.a[0] == b.a[0] == 0:
            return True
        check(a, b, f"passes {p.name} a local variable that holds", False)
    return not text
