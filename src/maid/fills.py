"""What a library call writes where it is pointed to, and how much of that its result says it wrote.

`char b[16]; read(fd, b, 16);` fills b only as far as read got. What was in b before still counts for the
rest, so a reconstruction that forgets to clear it is another function (lockstep.Run._fill).
"""

from __future__ import annotations

from . import symex as sx
from .lockops import eq, lt
from .symex import C, X

# (argument that says where, arguments whose product says how many bytes at most)
FILLS = {"read": (1, (2,)), "pread": (1, (2,)), "recv": (1, (2,)), "recvfrom": (1, (2,)), "fgets": (0, (1,)), "fread": (0, (1, 2)),
         "getcwd": (0, (1,)), "readlink": (1, (2,)), "gethostname": (0, (1,)), "getrandom": (0, (1,)), "snprintf": (0, (1,)),
         "vsnprintf": (0, (1,)), "strftime": (0, (1,))}
# and calls that fill a fixed number of bytes where this argument points, unless it is NULL
FIXED = {"waitpid": (1, 4), "wait": (0, 4), "pipe": (0, 8), "pipe2": (0, 8), "stat": (1, 144), "fstat": (1, 144), "lstat": (1, 144),
         "gettimeofday": (0, 16), "clock_gettime": (1, 16), "time": (0, 8), "strtol": (1, 8), "strtoul": (1, 8), "strtod": (1, 8),
         "strtoimax": (1, 8), "strtoumax": (1, 8), "sigemptyset": (0, 128), "sigfillset": (0, 128), "uname": (0, 390),
         "tcgetattr": (1, 60), "getrlimit": (1, 16), "localtime_r": (1, 56), "gmtime_r": (1, 56), "nanosleep": (1, 16),
         "sigaction": (2, 152), "sigprocmask": (2, 128), "times": (0, 32), "getrusage": (1, 144)}
MOST = 1 << 12  # bytes of a buffer that are followed
_COUNTED = frozenset("read pread recv recvfrom readlink getrandom".split())  # give back how many bytes they wrote, or -1
_ZERO = frozenset("""pipe pipe2 stat fstat lstat gettimeofday clock_gettime sigemptyset sigfillset uname tcgetattr getrlimit nanosleep sigaction
sigprocmask getrusage gethostname""".split())  # give back 0 when they worked, and -1
_BASED = frozenset("strtol strtoul strtoimax strtoumax".split())
# where less than all of it is sure to be written: the first bytes that are. The kernel's signal sets are 8 bytes, and a
# struct may have holes nobody fills.
_SURE = {"sigemptyset": 8, "sigfillset": 8, "sigprocmask": 8, "sigaction": 140, "localtime_r": 36, "gmtime_r": 36, "gethostname": 1}
# the kernel does the writing: a bad pointer makes them fail, where another function would crash
KERNEL = _COUNTED | frozenset("""getcwd waitpid wait pipe pipe2 stat fstat lstat uname getrlimit getrusage times nanosleep sigprocmask""".split())
# __read_chk and its like stop the program when the count (first) is more than the room there is (second)
ROOM = {"read": (2, 3), "recv": (2, 3), "fgets": (2, 1), "getcwd": (1, 2), "readlink": (2, 3), "snprintf": (1, 3), "vsnprintf": (1, 3)}


def expected(name: str, args: list[X], r: X):
    """What the C library says of the result r of such a call: (condition, a value that meets it for one that
    does not); None when it says nothing. Not to be had for counts that are not constants."""
    if name in ("recv", "recvfrom") and (args[3].op != "c" or args[3].a[0] & 0x20):
        return None  # with MSG_TRUNC it says how much there was, not how much it wrote
    if name in _COUNTED:
        n = args[FILLS[name][1][0]].a[0] + 2
        return lt(sx.add(r, C(1, 64)), C(n, 64), False), lambda v: v % n - 1
    if name in _ZERO:
        low = sx.trunc(r, 32)
        return lt(sx.add(low, C(1, 32)), C(2, 32), False), lambda v: v | sx.mask(32) if v & 1 else v & ~sx.mask(32)
    if name in ("waitpid", "wait"):
        return sx.lnot(lt(sx.trunc(r, 32), C(sx.mask(32), 32), True)), lambda v: v & 0x7FFF_FFFF
    if name == "fread":
        n = args[2].a[0]
        return sx.lnot(lt(C(n, 64), r, False)), lambda v: v % (n + 1)
    if name == "strftime":
        n = args[1].a[0]
        return lt(r, C(n, 64), False), lambda v: v % n
    return None


def written(name: str, args: list[X], r: X, i: int, n: int, got) -> X:
    """The condition on which byte i of n was written, r being the call's result. got() is a number nothing is
    known of, for what the result does not say. If byte i was written, so were all before it."""
    low, at = sx.trunc(r, 32), C(i, 64)

    def also(c: X) -> X:
        return c if c.op == "c" and c.a[0] else sx.lor(c, lt(at, got(), False))

    if name in _COUNTED:
        return lt(at, r, True)
    if name == "nanosleep":  # only when a signal cut it short
        return lt(at, got(), False)
    if name in _ZERO:
        sure = _SURE.get(name)
        ok = eq(low, C(0, 32))
        return ok if sure is None else also(ok if i < sure else C(0, 1))
    if name in ("waitpid", "wait"):
        return lt(C(0, 32), low, True)
    if name == "times":
        return sx.lnot(eq(r, C(sx.mask(64), 64)))
    if name in ("time", "strtod"):
        return C(1, 1)
    if name in _BASED:
        base = sx.trunc(args[2], 32)
        return also(C(int(base.op == "c" and (base.a[0] == 0 or 2 <= base.a[0] <= 36)), 1))
    if name in ("localtime_r", "gmtime_r"):
        return also(sx.lnot(eq(r, C(0, 64))) if i < _SURE[name] else C(0, 1))
    if name in ("fgets", "getcwd"):  # a character and the end of the text, at the least
        return also(sx.lnot(eq(r, C(0, 64))) if i < min(2, n) else C(0, 1))
    if name == "fread":
        return also(lt(at, sx.mul(r, C(args[1].a[0], 64)), False))
    if name in ("snprintf", "vsnprintf"):
        return also(sx.lnot(lt(low, C(i, 32), True)))
    if name == "strftime":
        return also(sx.land(sx.lnot(eq(r, C(0, 64))), sx.lnot(lt(r, at, False))))
    return lt(at, got(), False)


# ---------------------------------------------------------------------- calls in vain
# where a file's descriptor (or a kind of socket) and a path are among the arguments: none that is negative is open, and nothing has the name ""
_OPEN = {**dict.fromkeys("""read write recv send pread pwrite recvfrom sendto accept dup fchmod fchown listen bind connect shutdown setsockopt ftruncate
fsync fstat close lseek fdopen""".split(), (0,)), "dup2": (0, 1), "dup3": (0, 1), "socket": (0, 1, 2)}
_PATHS = {**dict.fromkeys("open creat unlink chdir mkdir rmdir remove access chmod chown truncate mkfifo stat lstat readlink fopen opendir".split(), (0,)),
          "openat": (1,), "rename": (0, 1), "link": (0, 1), "symlink": (0, 1)}
_NAMES = {"setenv": b"=", "unsetenv": b"=", "getenv": b""}  # and here a name that is empty, or has one of these in it
_NONE, _LONG, _INT = (0, sx.mask(64)), (sx.mask(64), sx.mask(64)), (sx.mask(32), sx.mask(32))
_SAYS = {**dict.fromkeys("fopen fdopen opendir getenv malloc calloc realloc fgets getcwd fread strtol strtoul".split(), _NONE),
         **dict.fromkeys("read write recv send pread pwrite recvfrom sendto readlink lseek".split(), _LONG),
         **dict.fromkeys("strncmp strncasecmp strcmp strcasecmp memcmp bcmp".split(), (0, sx.mask(32)))}


def vain(name: str, args: list[int], text) -> tuple[int, int] | None:
    """(what it gives back, which bits of that count) for a call that can give back only one thing with these arguments, wherever it
    is made: `read(-1, p, n)` fails. None for any other call. text(address) is the string constant there, if one is."""
    def number(k: int, bits: int = 32) -> int:
        return sx.signed(args[k], bits)

    if any(number(k) < 0 for k in _OPEN.get(name, ())) or any(not args[k] or text(args[k]) == b"" for k in _PATHS.get(name, ())):
        never = True
    elif name in _NAMES:
        given = text(args[0])
        never = not args[0] or given is not None and (not given or any(c in _NAMES[name] for c in given))
    elif name in ("malloc", "calloc", "realloc"):  # there is no room for that much
        never = (args[0] if name == "malloc" else args[1] if name == "realloc" else args[0] * args[1]) >= 1 << 47
    elif name in ("fopen", "fdopen"):
        mode = text(args[1])
        never = mode is not None and mode[:1] not in (b"r", b"w", b"a")
    elif name == "lseek":
        never = not 0 <= number(2) <= 4 or not number(2) and number(1, 64) < 0
    elif name in ("ftruncate", "truncate", "pread", "pwrite"):
        never = number(3 if name[0] == "p" else 1, 64) < 0
    elif name == "access":
        never = args[1] & 0xFFFF_FFF8
    elif name in ("kill", "raise"):
        never = not 0 <= number(name == "kill") <= 64
    elif name == "waitpid":
        never = args[2] & 0x1FFF_FFF4  # not a way to wait
    elif name == "shutdown":
        never = not 0 <= number(1) <= 2
    elif name == "fseek":
        never = not 0 <= number(2) <= 4
    elif name == "dup3":
        never = number(0) == number(1)
    elif name == "epoll_create":
        never = number(0) <= 0
    elif name == "fgets":
        never = number(1) <= 0
    elif name == "getcwd":
        never = not args[1] and args[0]
    elif name == "fread":
        never = not args[1] or not args[2]
    elif name in ("strtol", "strtoul"):  # there are no numbers to any other base
        never = number(2) not in (0, *range(2, 37))
    elif name in ("strcmp", "strncmp", "strcasecmp", "strncasecmp", "memcmp", "bcmp"):  # the same text, or none of it
        never = args[0] == args[1] or len(args) > 2 and not args[2]
    else:
        never = False
    return _SAYS.get(name, _INT) if never else None
