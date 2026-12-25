"""One function run on one input, twice at once: on numbers by emulate.Machine, and on expressions over the
function's inputs here (for compare.py).

Machine says what the code does with this input. The expressions say what it does with every other input that
takes the same way through it: what comes back, what is written where, and which conditions decided the way.
Every register either reading writes is compared after each instruction, and every byte stored, so a mistake
in one of them stops the run instead of reaching a verdict. Nothing runs on the processor (emulate.py), and
no call leaves the interpreter: an import is an event with its arguments, and what it returns is an input.

Memory is a set of objects: the program's own writable data, the function's stack frame, the arguments its
caller left on the stack, and one object for each pointer value it follows, wherever that pointer came from.
An object's bytes are inputs until they are written. Objects are taken not to overlap; compare.py says where
that matters.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field, replace

import iced_x86 as ix

from . import emulate, fills, libsigs
from . import symex as sx
from .cfg import NORETURN
from .emulate import CC, Stop
from .fills import FILLS, FIXED
from .lockops import _FULL, _IMM, _MAKER, _XMM, DO, MORE, SEPARATE, Fault, Half, Trap, eq, lt, on_stack, sign
from .symex import C, S, X

WINDOW = 1 << 20  # bytes to each side of a pointer that belong to its object
FIRST_OBJECT = 0x1000_0000_0000
SPACING = 1 << 32
LOWEST, HIGHEST = 0x10000, 0x7FFF_FFFF_F000  # where a pointer that is followed may point
MAX_NODES = 1500  # an expression nested deeper becomes unknown
FRAME, ARGS, IMAGE = "frame", "args", "image"
NOWHERE = "nowhere"  # what a run that goes on past a crash reads and writes there
BLIND = "what is read where nothing is"
UNREAD = "gives back for a place that cannot be read"
SYSV = sx.SYSV_ARGS
ENTRY = frozenset(r + "0" for r in sx.GPR64)  # the registers as the function finds them
KEPT_BYTES = 1 << 19  # entries copied for the state of memory at each call
KEPT = ("rbx", "rbp", "r12", "r13", "r14", "r15")  # a function gives these back as it found them
_NORET = {n.lstrip("_") for n in NORETURN}
_HIGH8 = sx._HIGH8
_CC = sx._CC
# imports that look at no memory of the program and change none: only their arguments and their order count
SCALAR = frozenset("""abs labs isalnum isalpha isblank iscntrl isdigit isgraph islower isprint ispunct isspace isupper isxdigit tolower
toupper htonl htons ntohl ntohs getpid getppid getuid geteuid getgid getegid rand random srand srandom sleep usleep clock _exit
putchar getchar malloc close alarm sysconf umask getpagesize __stack_chk_fail""".split())
FRESH = frozenset("malloc calloc strdup strndup fopen fopen64 fdopen opendir".split())  # give memory nothing else points to
BLOCKS = FRESH & {"malloc", "calloc", "strdup", "strndup"}
ONLY_LOOKS = frozenset("strlen strnlen strcmp strncmp memcmp bcmp strchr strrchr memchr".split())  # stand-ins that write nothing
# calls whose floating-point arguments and results are known: how many of the first, and whether the second
FLOATS = {**dict.fromkeys("sin cos tan asin acos atan sinh cosh tanh exp exp2 log log2 log10 sqrt cbrt floor ceil round trunc rint fabs".split(), 1),
          **dict.fromkeys("pow fmod atan2 hypot fmin fmax".split(), 2)}
FLOAT_RESULT = {*FLOATS, "atof", "strtod", "difftime"}
# calls that change what an earlier one pointed the program to
CHANGES = {**dict.fromkeys(("getenv", "secure_getenv"), {"setenv", "unsetenv"}), "strerror": {"strerror", "perror"}, "setlocale": {"setlocale"}, "nl_langinfo": {"nl_langinfo", "setlocale"},
           **dict.fromkeys(("__ctype_b_loc", "__ctype_tolower_loc", "__ctype_toupper_loc"), {"setlocale"})}
# variables of the C library, and the calls that change them
VARIABLES = {**dict.fromkeys(("environ", "__environ", "_environ"), {"setenv", "unsetenv"}), "error_message_count": {"error"}}
HANDLERS = {"raise", "kill", "pause"}  # may run a function of the program before they come back
# calls that give back a file or -1, how many bytes or -1, and 0 or -1. When they fail they say why in errno.
FILES = frozenset("open creat socket dup dup2 dup3 accept openat epoll_create epoll_create1 eventfd fileno".split())
COUNTS = frozenset("read write recv send pread pwrite recvfrom sendto readlink".split())
ZERO = frozenset("""close unlink chdir mkdir rmdir fclose fflush rename remove access chmod chown fchmod fchown link symlink kill listen bind
connect shutdown setsockopt ftruncate truncate fsync setenv unsetenv setuid setgid closedir fseek raise mkfifo pipe stat fstat lstat""".split())
# calls that give back an int: the upper half of rax is whatever it is
INT_RESULT = FILES | ZERO | frozenset("""isalnum isalpha isblank iscntrl isdigit isgraph islower isprint ispunct isspace isupper isxdigit tolower
toupper abs getpid getppid fork wait waitpid system rand atoi strcmp strncmp strcasecmp strncasecmp memcmp bcmp printf fprintf puts fputs putchar
fputc getchar fgetc sprintf snprintf getopt poll select""".split())
# of the calls above, those that leave errno alone whatever happens
_NO_ERRNO = SCALAR - {"close", "malloc", "putchar", "getchar", "sleep", "usleep", "sysconf", "clock"} \
    | {"floor", "ceil", "round", "trunc", "rint", "fabs", "cbrt", "atan", "fmin", "fmax"}
# they change nothing a program looks at (for what free leaves in the block it is given, see Run._free)
HARMLESS = frozenset("""free __ctype_get_mb_cur_max __freading __fwriting __freadable __fwritable __fpending __flbf fputc_unlocked fputs_unlocked
fwrite_unlocked putchar_unlocked putc_unlocked fflush_unlocked ferror_unlocked feof_unlocked nl_langinfo mbsinit iswprint iswalnum iswalpha iswspace
iswdigit iswpunct iswupper iswlower towlower towupper wcwidth wcslen wcscmp secure_getenv posix_fadvise sigismember exit _exit _Exit abort""".split())
# which argument is a stream: what is inside one changes with every such call
STREAMS = {"fputs": 1, "fputc": 1, "fprintf": 0, "vfprintf": 0, "fwrite": 3, "fread": 3, "fgets": 2, "fflush": 0, "fseek": 0, "fseeko": 0,
           "fgetc": 0, "ungetc": 1, "fputs_unlocked": 1, "fputc_unlocked": 1, "fwrite_unlocked": 3, "getline": 2, "getdelim": 3, "__uflow": 0,
           "__overflow": 0, "rewind": 0, "fscanf": 0, "setvbuf": 0, "setbuf": 0, "clearerr": 0, "fclose": 0}
# the C library's own headers turn putchar(c) into putc(c, stdout), and so on: which argument is the stream, which one, and the shorter name
SHORTER = {"fputc": (1, "stdout", "putchar"), "fgetc": (0, "stdin", "getchar"), "vfprintf": (0, "stdout", "vprintf"), "fprintf": (0, "stdout", "printf")}
_STANDARD = {"stdin": "stdin", "stdout": "stdout", "stderr": "stderr", "__stdinp": "stdin", "__stdoutp": "stdout", "__stderrp": "stderr"}
# calls that change a stream they are not given
_STDIO = frozenset("putchar puts printf vprintf getchar perror err errx warn warnx error putchar_unlocked".split())
# they read the argument list they are given, and leave it further on
_VA_LIST = frozenset("vprintf vfprintf vdprintf vsprintf vsnprintf vasprintf vsyslog verr verrx vwarn vwarnx".split())
INTO_FIRST = libsigs.INTO_FIRST | frozenset("strtol strtoul strtod strtoimax strtoumax".split())  # may point into their first argument
_GIVES_FIRST = frozenset("strcpy strcat strncpy strncat".split())  # give back their first argument
_COPIERS = frozenset("strcpy stpcpy strcat strncpy".split())  # stand-ins that write: only where nothing overlaps does C say what
_KEEPS = frozenset("gettext dgettext dcgettext textdomain bindtextdomain atexit signal".split())  # may hold on to what they are given
_AS_NUMBER = "it does more with the address of a constant or a function than use it, and that address is another one in the program"
_MOVES = "the original does more with an address in the program or a library than use it, and those are loaded elsewhere every time"
_LOCALS = "it tells where one local variable lies from where another does, or makes a number of that, which C leaves to the compiler"


def _named(names: str) -> frozenset:
    return frozenset(getattr(ix.Mnemonic, n) for n in names.split())


# vector instructions that take 16 bytes from anywhere: the others crash unless the address is a multiple of 16
_ANYWHERE = _named("MOVUPS MOVUPD MOVDQU LDDQU LEA NOP PCMPESTRI PCMPESTRM PCMPISTRI PCMPISTRM")
# instructions that pass an address on whole, that compare or add, and that may name a register without reading it
_PASS_ON = _named("""MOV PUSH POP XCHG CALL JMP RET LEAVE NOP MOVQ MOVDQA MOVDQU MOVAPS MOVUPS MOVAPD MOVUPD PUNPCKLQDQ PUNPCKHQDQ UNPCKLPD
UNPCKHPD SHUFPD PSHUFD MOVHLPS MOVLHPS MOVHPS MOVHPD MOVLPS MOVLPD MOVSD MOVSQ STOSQ PSRLDQ""")
_REACH = _named("ADD SUB CMP TEST INC DEC")
_LANES = {ix.Mnemonic.PSHUFD: (0x44, 0xEE, 0x4E, 0xE4), ix.Mnemonic.PSRLDQ: (8,)}  # those that keep both halves of a register whole
_SELF = _named("XOR SUB SBB PXOR XORPS")
_INFO = ix.InstructionInfoFactory()
_ROUND = re.compile(r"ret\d+:(?:malloc|calloc|realloc|strdup|strndup)")  # an address that is a multiple of 16
FOREIGN = 0x7E00_0000_0000  # from here on is what the program imports taken to be, below the stack as the system has it
ERRNO = "&errno"
# _FORTIFY_SOURCE's names: the arguments that the plain function does not have
_CHK = {"printf": (0,), "fprintf": (1,), "dprintf": (1,), "sprintf": (1, 2), "snprintf": (2, 3), "asprintf": (1,), "syslog": (1,),
        "vprintf": (0,), "vfprintf": (1,), "vsprintf": (1, 2), "vsnprintf": (2, 3), "strcpy": (2,), "strcat": (2,), "stpcpy": (2,),
        "strncpy": (3,), "strncat": (3,), "read": (3,), "recv": (3,), "fgets": (1,), "fread": (1,), "getcwd": (2,), "readlink": (3,)}
ALIASES = {"__isoc23_strtol": "strtol", "__isoc23_strtoul": "strtoul", "__isoc23_strtoll": "strtol", "__isoc23_strtoull": "strtoul",
           "strtoll": "strtol", "strtoull": "strtoul", "strtoimax": "strtol", "strtoumax": "strtoul", "__isoc23_strtoimax": "strtol",
           "__isoc23_strtoumax": "strtoul", "atoll": "atol", "putc": "fputc", "_IO_putc": "fputc", "open64": "open", "fopen64": "fopen",
           "lseek64": "lseek", "pread64": "pread", "stat64": "stat", "fstat64": "fstat", "lstat64": "lstat", "getc": "fgetc", "_IO_getc": "fgetc",
           **{f"__isoc{y}_{n}": n for y in ("99", "23") for n in ("scanf", "fscanf", "sscanf", "vscanf", "vfscanf", "vsscanf")}}
POINTER_CALL = "a function pointer"
COPIES = {"memcpy", "memmove", "memset", "__memcpy_chk", "__memmove_chk", "__memset_chk", "bzero", "explicit_bzero", "mempcpy"}


class Discover(Exception):
    """A value is followed as a pointer for the first time: the run starts again with it pointing somewhere."""

    def __init__(self, name: str):
        self.name = name


class Disagree(Stop):
    """maid's two readings of an instruction differ: neither can be trusted here."""


@dataclass
class Event:
    """One call that leaves the program."""
    name: str
    args: list[X]
    rest: tuple[list[X], list[X]]  # registers that may hold further arguments: whole numbers, and floating point
    stores: dict  # what had been written when it was made
    frame: dict  # and what the stack held
    since: int  # where this side's part of the path begins, and how long the path was
    until: int
    freed: dict = field(default_factory=dict)  # what had been written in the block that free was given
    binary: bool = False  # strtol and its like as C23 has them, where that matters: they read 0b10 as 2


@dataclass
class Side:
    """What one run did."""
    how: str  # returned, faulted, ended (a call that does not come back), stopped
    why: str = ""
    result: X | None = None
    xmm0: X | None = None
    writes: dict = field(default_factory=dict)  # object -> offset -> (expression, byte of it)
    touched: dict = field(default_factory=dict)  # object -> offsets read or written
    events: list[Event] = field(default_factory=list)
    # (load?, object, offset, bytes, value, how) outside the frame, in order. load? None: a call that may keep the object's address
    trace: list = field(default_factory=list)
    branches: set = field(default_factory=set)  # (branch, taken?)
    ran: set = field(default_factory=set)  # instruction addresses
    steps: int = 0
    long: bool = False  # stopped for having run too long
    trapped: bool = False  # crashed at an instruction that is there to do so
    within: int = 0  # crashed inside this call to a stand-in of maid's, counted from 1
    streams: set = field(default_factory=set)  # what the streams given to imports are made of
    sizes: dict = field(default_factory=dict)  # block from malloc or calloc -> how many bytes were asked for
    reused: set = field(default_factory=set)  # blocks that may lie where one did that something may still point to
    low: int = 0  # how far down the stack it went, and how far up into its caller's part it wrote
    high: int = 0
    root: bool = False  # it took a square root without the library
    nothing: bool = False  # a copy of no bytes was given NULL, which C leaves open
    astray: list = field(default_factory=list)  # what the addresses are made of that it wrote to where nothing is, going on past a crash
    since: int = 0  # where its part of the path begins


@dataclass
class Choice:
    """One point where the way depended on the input."""
    kind: str  # if (value 0 or 1), pick (one of many values)
    what: X
    value: int
    at: int
    assumed: bool = False  # the other side is outside what is compared, with the reason in note
    note: str = ""

    @property
    def held(self) -> X:
        if self.kind == "pick":
            return sx.cmp("eq", self.what, C(self.value, self.what.w))
        return self.what if self.value else sx.lnot(self.what)


class Input:
    """One input: a value for every register, memory byte and import result a run asks about. What was not
    chosen comes from the seed, special values first (symex.Env)."""

    def __init__(self, seed: int = 0, chosen: dict[str, int] | None = None, data: dict | None = None, extra: tuple = ()):
        self.seed = seed
        self.chosen = dict(chosen or {})  # symbol -> value
        self.data = dict(data or {})  # (object, offset) -> byte
        self.extra = extra
        self.at: View | None = None  # where the program lay when this input was found
        self.pointers: set[str] = set()  # the symbols that were known to be pointers then,
        self.values: dict[str, int] = {}  # what each symbol was,
        self.words: dict[tuple, int] = {}  # and what was in memory, eight bytes at a time: (object, offset) -> number
        self._env = sx.Env(seed, None, extra)

    def value(self, name: str, w: int) -> int:
        v = self.chosen.get(name)
        return (self._env.sym(name, w) if v is None else v) & sx.mask(w)


class World:
    """What the two runs of one comparison share: the input, the ways taken so far, the names of things."""

    def __init__(self, given: Input, pointers: set[str], terms: dict | None = None, here: bool = False):
        """here: what is asked is what this one input shows, so where maid put the stack will do for where it is."""
        self.input, self.here = given, here
        self.terms = {} if terms is None else terms  # (operation, operands) -> number, for every run of a comparison
        self.made_of: dict[str, frozenset[str]] = {}  # symbol of a term -> the symbols it is computed from
        self.nan: set[str] = set()  # terms whose value here is not a number: its bits are not to be relied on
        self.pointers = pointers  # symbols followed as pointers in some run
        self.env = sx.Env(0)
        self.path: list[Choice] = []
        self.holds: set[X] = set()
        self.fixed: dict[X, int] = {}  # expressions a pick settled
        self.cells: dict[str, dict[int, tuple[X, int]]] = {}  # object -> offset -> byte of an input
        self.cell_at: dict[str, tuple[str, int, int]] = {}  # symbol -> where its bytes are
        self.values: dict[str, tuple[int, int]] = {}  # symbol -> (value, width), every one a run asked about
        self.places: dict[str, int] = {}  # object -> concrete address
        self.placed: dict[str, int] = {}  # pointer symbol -> where maid put it when this run began
        self.maybe: dict[X, tuple] = {}  # a byte a call may have written -> (whether it did, its byte, the one before, which call, where)
        self.reach: dict[str, list[int]] = {}  # call -> how far it is known to have written, and not to have
        self.valid: set[str] = set()  # pointers known to point somewhere
        self.why_not: dict[str, None] = {}  # reasons no mark can be given, in order
        self.unsure: dict[str, None] = {}  # reasons a difference would not count either
        self.vain: dict[str, tuple[int, int]] = {}  # result of a call that cannot succeed here -> (what it is, which bits of it are)
        self.idle: set[X] = set()  # files the original was seen to print nothing to
        self.count = 0
        self.other_nan = False  # the last term gave another number that is not one than the same term did before

    # ------------------------------------------------------------------ names
    def symbol(self, name: str, w: int) -> X:
        if name not in self.values:
            v = self.input.value(name, w)
            if name not in self.input.chosen:
                if name in self.vain:
                    v = v & ~self.vain[name][1] | self.vain[name][0]
                elif name in self.pointers:
                    v = self.nice(name)
            self.values[name] = v, w
            self.env.fixed[name] = v
        return S(name, w)

    def nice(self, name: str) -> int:
        return FIRST_OBJECT + SPACING * (1 + sorted(self.pointers).index(name))

    def unknown(self, why: str, value: int, w: int, unsure: bool = False) -> X:
        """A value maid does not follow: known for this input only. unsure: not even that (it was never set)."""
        self.count += 1
        name = f"?{'!' if unsure else ''}{why}#{self.count}"
        self.env.fixed[name] = value & sx.mask(w)
        return S(name, w)

    def term(self, op: str, args: list[X], value: int, w: int, nan: bool = False) -> X:
        """The result of an operation the expressions do not follow: the same symbol for the same operands, in
        either order for a sum and a product (only which of two NaNs comes out hangs on that)."""
        if op.lower() in ("addsd", "mulsd", "addss", "mulss") and (op, args[1], args[0]) in self.terms:
            args = args[::-1]
        name = f"~{op}#{self.terms.setdefault((op, *args), len(self.terms) + 1)}"
        if nan and self.env.fixed.get(name, value) != value:
            self.other_nan = True  # the order says which of the two comes out: taken as the same
            value = self.env.fixed[name]
        self.env.fixed[name] = value
        self.made_of[name] = self.syms(*args)
        if nan:
            self.nan.add(name)
        return S(name, w)

    def compare_term(self, op: str, a: X, b: X, value: int, turned: int) -> tuple[X, bool]:
        """term for a comparison, whichever way round it was asked first; True when that was the other way."""
        if (op, a, b) not in self.terms and (op, b, a) in self.terms:
            return self.term(op, [b, a], turned, 8), True
        return self.term(op, [a, b], value, 8), False

    def syms(self, *xs: X) -> frozenset[str]:
        """The symbols in xs, and those the terms in them are computed from."""
        out = frozenset().union(*(x.syms() for x in xs))
        return out.union(*(self.made_of[n] for n in out if n in self.made_of))

    def ev(self, x: X) -> int:
        return sx.ev(x, self.env)

    def block(self, why: str) -> None:
        self.why_not.setdefault(why)

    # ------------------------------------------------------------------ ways
    def decide(self, c: X, at: int, assumed: bool = False, note: str = "") -> bool:
        """The truth of c on this input, written down unless the way here already settles it."""
        if c.op == "c":
            return bool(c.a[0])
        if c in self.holds:
            return True
        if sx.lnot(c) in self.holds:
            return False
        assumed = self._by_stack(c, at) or assumed
        v = self.ev(c)
        self.doubt(c, "a branch depends on")
        self._note(Choice("if", c, v, at, assumed, note))
        return bool(v)

    def expect(self, name: str, c: X, fix) -> None:
        """Take c, which the C library says of a call's result, as given; a result chosen otherwise is put right."""
        if c.op == "c" or c in self.holds:
            return
        if not self.ev(c):
            v, bits = self.values.pop(name)
            self.input.chosen[name] = fix(v) & sx.mask(bits)
            self.env.memo.clear()
            self.symbol(name, bits)
        self._note(Choice("if", c, 1, 0, True, "what the C library says of the result"))

    def settle(self, x: X, at: int) -> tuple[X, int]:
        """A byte a call may have written over one nothing was ever stored in: which of the two it is."""
        part = x, 0
        while part[0] in self.maybe:
            c, new, old, call, i = self.maybe[part[0]]
            if not any(n.startswith("?") for n in old[0].syms()):
                break
            far = self.reach.setdefault(call, [-1, 1 << 62])
            if far[0] < i < far[1]:
                far[not self.decide(c, at)] = i
            part = new if i <= far[0] else old
        return part

    def pick(self, x: X, at: int) -> int:
        """The value of x on this input; every other value is another way."""
        if x.op == "c":
            return x.a[0]
        if x in self.fixed:
            return self.fixed[x]
        by = self._by_stack(x, at)
        v = self.ev(x)
        self.doubt(x, "an address or a count depends on")
        self._note(Choice("pick", x, v, at, by))
        self.fixed[x] = v
        return v

    def _by_stack(self, x: X, at: int) -> bool:
        if "rsp0" in x.syms() and not self.here:
            raise Stop(f"what the code does at {at:#x} depends on where the stack is")
        return "rsp0" in x.syms()

    def _note(self, c: Choice) -> None:
        self.path.append(c)
        self.holds.add(c.held)

    def doubt(self, x: X, what: str) -> None:
        for n in sorted(n for n in self.syms(x) if n.startswith("?")):
            text = f"{what} {n.lstrip('?!').split('#')[0]}"
            self.block(text)
            if n.startswith("?!"):
                self.unsure.setdefault(text)

    # ------------------------------------------------------------------ memory
    def cell(self, obj: str, off: int, n: int) -> None:
        """Make inputs of n bytes of an object that nothing named yet."""
        have = self.cells.setdefault(obj, {})
        k = off
        while k < off + n:
            size = next(z for z in (8, 4, 2, 1) if k + z <= off + n and not any(k + i in have for i in range(z)))
            name = f"[{obj}{k:+#x}]{size}" if obj != IMAGE else f"[{k:#x}]{size}"
            data = self.input.data
            if name not in self.input.chosen and any((obj, k + i) in data for i in range(size)):
                v = self.input.value(name, 8 * size).to_bytes(size, "little")
                self.input.chosen[name] = int.from_bytes(bytes(data.get((obj, k + i), v[i]) for i in range(size)), "little")
            x = self.symbol(name, 8 * size)
            self.cell_at[name] = obj, k, size
            for i in range(size):
                have[k + i] = x, i
            k += size


class Lab(emulate.Machine):
    """Machine, with its memory replaced by the objects the expression side resolves for it."""

    def __init__(self, view, limits):
        super().__init__(view, limits, fast=False)
        self.mem: dict[int, int] = {}
        self.due: list[tuple[int, bytes]] = []  # what the expression side says the next stores are

    def read(self, addr: int, n: int) -> bytes:
        try:
            return bytes(self.mem[a] for a in range(addr, addr + n))
        except KeyError:
            raise Disagree(f"the two readings differ on what is read at {addr:#x}") from None

    def write(self, addr: int, data: bytes) -> None:
        if not self.due or self.due[0] != (addr, data):
            raise Disagree(f"the two readings differ on what is written at {addr:#x}")
        self.written += len(data)
        if self.written > self.lim.write_bytes:
            raise Stop(f"wrote more than {self.lim.write_bytes} bytes")
        self.due.pop(0)
        self.mem.update(zip(range(addr, addr + len(data)), data))

    def step(self, ins, depth: int) -> tuple[int, int]:
        more = MORE.get(ins.mnemonic)
        if more is None:
            return super().step(ins, depth)
        more(self, ins)
        return ins.next_ip, depth


class View:
    """The program with its reconstruction beside it, as one image. A program that may be loaded anywhere is
    put high up, as it would be: at the low addresses of its file, an offset in a struct (0x1040) and a
    place in the program would look the same, and address 0 would be a part of it."""

    HIGH = 0x5500_0000_0000

    def __init__(self, binary, rebuilt=None, shift: int = 0x5_5555):
        """shift: where in the room the system has for it, 28 bits of pages. The C cannot know, so it cannot act on it."""
        self.b = binary
        self.bitness, self.symbols, self.zero_fill, self.go_functions = binary.bitness, {}, [], 0
        up = self.up = self.HIGH + ((shift & 0xFFF_FFFF) << 12) if min(s.addr for s in binary.sections) < LOWEST else 0
        self.abroad = FOREIGN + ((shift >> 28 & 0xFFF_FFFF) << 12)
        self.weak = {n.split("@")[0] for n in getattr(binary, "weak_imports", ())}
        self.loose: set[int] = set()  # instructions that need no address to be a multiple of 16
        self.reads: dict[int, tuple] = {}  # instruction -> (registers it reads as numbers, those it makes an address of)
        self.placed: dict[X, frozenset] = {}  # expression -> the places it holds the address of (Run._places)
        self.mine = [replace(s, addr=s.addr + up) for s in rebuilt.sections] if rebuilt else []
        self.blob = bytearray(rebuilt.blob if rebuilt else b"")
        for k in rebuilt.words if rebuilt and up else ():
            self.blob[k:k + 8] = (int.from_bytes(self.blob[k:k + 8], "little") + up).to_bytes(8, "little")
        self.sections = [*(replace(s, addr=s.addr + up) for s in binary.sections), *self.mine]
        names = binary.plt_names() | (rebuilt.externs if rebuilt else {})
        self.externs = {a + up: n.split("@")[0] for a, n in names.items()}
        copied = getattr(binary, "copied", ())
        self.got = {a + up: n.split("@")[0] for a, n in binary.got_names.items() if a not in copied}
        self.copied = {a + up: binary.got_names[a].split("@")[0] for a in copied if a in binary.got_names}  # stdout and its like
        # what the variables stdin, stdout and stderr hold when the function begins
        self.standard = {f"[{a:#x}]8": _STANDARD[n] for a, n in self.copied.items() if n in _STANDARD} | {f"[&{n}+0x0]8": s for n, s in _STANDARD.items()}
        self.streams = [*((IMAGE, a) for a, n in self.copied.items() if n in _STANDARD), *((f"&{n}", 0) for n in _STANDARD)]  # where they are
        self.locals = {a + up: v for a, v in rebuilt.locals.items()} if rebuilt and rebuilt.locals is not None else None
        self.words = {s.addr + k - s.offset for s in self.mine for k in rebuilt.words if s.offset <= k < s.offset + s.size} if rebuilt else set()
        self.slots = {a + up: v + up for a, v in getattr(binary, "relative_slots", {}).items()}
        self.own = {n: a + up for n, a in rebuilt.extra.items()} if rebuilt else {}  # maid's stand-ins for library functions
        self.stood_in: set[str] = set()  # the ones that were used
        self.foreign: dict[str, int] = {}  # an import, by its name -> the address it is taken to have
        self.decoded: dict = {}
        self.moved: dict = {}
        # where its code and data are: a constant in here is a place, one outside it an offset
        near = 1 << 31 if up else 0
        code = min((s.addr for s in self.sections if s.exec), default=0)
        self.span = code - near, max(s.end for s in self.sections) + 0x10000 + near

    def import_address(self, name: str) -> int:
        return self.foreign.setdefault(name, self.abroad + SPACING * len(self.foreign))

    def anywhere(self, a: int) -> bool:
        """Whether an address may be of memory that neither the program nor a library has."""
        return LOWEST <= a < HIGHEST and not self.span[0] <= a < self.span[1] and self.import_at(a) is None

    def brought(self, given: Input) -> Input:
        """An input that was found with the program somewhere else, as it is here: what it says of an address is about the same thing."""
        old = given.at
        if old is None or old is self:
            return given
        end = max((s.end for s in old.b.sections), default=0) + old.up

        def new(v: int) -> int:
            if old.up <= v < end:
                return v - old.up + self.up
            if (name := old.import_at(v)) is not None and v >= old.abroad:
                return self.import_address(name) + (v - old.abroad) % SPACING
            return v

        def named(text: str) -> str:
            return re.sub(r"0x[0-9a-f]+", lambda m: hex(new(int(m[0], 16))), text)

        def there(obj: str, off: int) -> tuple[str, int]:
            return (obj, new(off)) if obj == IMAGE else (named(obj), off)

        out = Input(given.seed, {named(k): new(v) for k, v in given.chosen.items()}, {there(*k): v for k, v in given.data.items()}, tuple(new(v) for v in given.extra))
        for (obj, off), v in given.words.items():
            if (to := new(v)) != v:
                obj, off = there(obj, off)
                out.data.update(((obj, off + i), b) for i, b in enumerate(to.to_bytes(8, "little")) if (obj, off + i) in out.data)
        out.pointers, out.values = {named(n) for n in given.pointers}, {named(n): new(v) for n, v in given.values.items()}
        return out

    def import_at(self, a: int) -> str | None:
        """The import at an address import_address gave, or whose stub is at a."""
        if self.abroad <= a < self.abroad + SPACING * len(self.foreign):
            return list(self.foreign)[(a - self.abroad) // SPACING]
        return self.externs.get(a)

    def place(self, a: int) -> object:
        """What of the reconstruction's own lies at a, or up to a; or that the program does, which moves as a whole, where only
        the system knows its address."""
        if a < LOWEST or a >= HIGHEST:
            return None
        there = self.import_at(a)
        if there is not None:
            return there
        for k in (a, a - 1):
            s = next((s for s in self.mine if s.contains(k)), None)
            if s is not None:
                return s.addr
            if self.up and self.section_for(k) is not None:
                return self.up
        return None

    def plain(self, text: str) -> str:
        """Text with every place in the program as its file has it."""
        if not self.up:
            return text
        lo, hi = self.up, max(s.end for s in self.sections)
        return re.sub(r"0x[0-9a-f]+", lambda m: f"{int(m[0], 16) - lo:#x}" if lo <= int(m[0], 16) < hi else m[0], text)

    def section_for(self, a: int):
        s = self.b.section_for(a - self.up)
        if s is None:
            return next((s for s in self.mine if s.contains(a)), None)
        return s if not self.up else self._moved(s)

    def _moved(self, s):
        got = self.moved.get(s.addr)
        if got is None or got.name != s.name:
            got = self.moved[s.addr] = replace(s, addr=s.addr + self.up)
        return got

    def read(self, a: int, n: int) -> bytes:
        s = next((s for s in self.mine if s.contains(a)), None)
        if s is None:
            return self.b.read(a - self.up, n)
        return bytes(self.blob[s.offset + a - s.addr:s.offset + min(a + n, s.end) - s.addr])

    def plt_names(self) -> dict:
        return self.externs

    def is_stub_section(self, s) -> bool:
        return self.b.is_stub_section(s)

    def constant(self, a: int, n: int) -> bytes | None:
        """n bytes at a when they never change; None in memory that can be written."""
        s = self.section_for(a)
        if s.nobits or "w" in (s.flags or "").lower() and not (
                s.name.startswith(".data.rel.ro") and not any(slot in self.got for slot in range(a - 7, a + n))):
            return None  # (.data.rel.ro is made read-only before the program's own code runs)
        out = bytearray(self.read(a, n))
        for slot in range(a - 7, a + n) if self.slots else ():
            v = self.slots.get(slot)
            if v is not None:
                for i, x in enumerate((v & sx.mask(64)).to_bytes(8, "little")):
                    if a <= slot + i < a + n:
                        out[slot + i - a] = x
        return bytes(out)

    def same_place(self, a: int, b: int) -> bool | None:
        """Whether the original's address a and the reconstruction's b stand for the same thing. None: b is
        something the source defines itself, and what it has to be the same as is not known."""
        there = self.import_at(a)
        if a == b or there is not None and there == self.import_at(b):
            return True
        s = next((s for s in self.mine if s.contains(b)), None)
        if s is None:
            return False
        one, two = self.text(a), self.text(b)
        if "S" not in s.flags or two is None:  # not a string by itself: bytes may follow the zero in it
            return None
        return one == two

    def text(self, a: int, most: int = 1 << 16) -> bytes | None:
        """The bytes of a string constant at a, up to its end."""
        s = self.section_for(a)
        if s is None or s.exec or "w" in (s.flags or "").lower() or s.nobits:
            return None
        raw = self.read(a, min(most, s.end - a))
        end = raw.find(b"\0")
        return raw[:end] if end >= 0 else None


class Run:
    """One side: the original function, or the one that rebuilds it."""

    def __init__(self, view: View, world: World, params: list[str] | None, limits: emulate.Limits, own: tuple[int, int],
                 entry: int = 0):
        self.v, self.w = view, world
        self.m = Lab(view, limits)
        self.m._decoded = view.decoded
        self.limits = limits
        self.own = own  # the original function
        self.entry = entry  # what takes its place wherever it is called, when this is the reconstruction
        self.part: dict[str, int] = {}  # register -> how many of its low bytes were written since the whole of it was
        self.saw: list[X] = []  # addresses the instruction read in memory
        self.before: dict[str, X] = {}  # the registers as they were when it started
        self.lent: set[int] = set()  # calls given the address of something in the frame
        self.homes = set(range(8))  # places in the frame that hold a return address
        self.frames = [(0, entry)]  # and one for each function not yet left, with where that begins
        self.copying: list | None = None  # [stack pointer, name, its source, first place written, bytes written] of such a stand-in
        self.freed: set[str] = set()  # objects given back
        self.others: int = 0  # the last call to free that something else may have pointed to as well
        self.past = False  # go on where the code would crash (compare.Comparison._idle)
        self.fill = 0  # what is read there, as a number
        self.skip: set[int] = set()  # and leave out these calls to stand-ins, giving back what is not known
        self.stood = (0, 0, "")  # the last such call: its number, the stack pointer there, the function
        self.out = Side("stopped")
        self.regs: dict[str, X] = {}
        self.xmm: dict[str, list[tuple[X, int]]] = {}
        self.shadow: dict[str, dict[int, tuple[X, int]]] = {}
        self.flags: tuple | None = None
        self.wrote: list = []
        self.fresh: set[str] = set()  # objects written to since the last call left the program
        self.snap: dict[str, dict] = {}  # what was written, as of that call
        self.kept = 0  # bytes in all such copies
        self.since = len(world.path)
        self.out.since = self.since
        self.sp0 = self.m.sp0 - 8  # as the caller's call leaves it: 8 past a multiple of 16
        for r in sx.GPR64:
            if r == "rsp":
                x = S("rsp0")
                world.env.fixed["rsp0"] = self.sp0
            elif params is None or r in params:
                x = world.symbol(r + "0", 64)
            else:  # a register the source has no name for
                x = world.unknown(f"what {r} holds when the reconstruction starts", world.input.value(r + "0", 64) ^ 0x5A5A, 64, True)
            self.regs[r] = x
        self.found = dict(self.regs)
        for i in range(16):
            name = f"xmm{i}"
            if params is None or name in params:
                lo = world.symbol(name + "_0", 64)
                hi = world.unknown(f"the upper half of {name}", 0, 64, True)
            else:
                lo = hi = world.unknown(f"what {name} holds at the start", 0, 64, True)
            self.xmm[name] = [(lo, k) for k in range(8)] + [(hi, k) for k in range(8)]
        for r, x in self.regs.items():
            self.m.regs[getattr(ix.Register, r.upper())] = world.ev(x)
        for r, x in _XMM.items():
            self.m.regs[r] = self._num(self.xmm[x])
        self._put_bytes(FRAME, 0, C(self.m.ret_sentinel, 64), concrete=True)

    # ------------------------------------------------------------------ values
    def _num(self, parts) -> int:
        v, seen = 0, {}
        for i, (x, k) in enumerate(parts):
            n = seen.get(x)
            if n is None:
                n = seen[x] = self.w.ev(x)
            v |= (n >> 8 * k & 0xFF) << 8 * i
        return v

    def getr(self, reg) -> X:
        full, size = emulate._rinfo(reg)
        fam = _FULL.get(full)
        if fam is None:
            raise Stop(f"{sx._REGNAME.get(reg)} is not modelled")
        v = self.regs[fam]
        if reg in _HIGH8:
            return sx.trunc(sx.shift("lshr", v, C(8, 64)), 8)
        return sx.trunc(v, size * 8)

    def setr(self, reg, v: X) -> None:
        full, size = emulate._rinfo(reg)
        fam = _FULL.get(full)
        if fam is None:
            raise Stop(f"{sx._REGNAME.get(reg)} is not modelled")
        old = self.regs[fam]
        if v.depth > MAX_NODES:
            v = self.w.unknown("a value too long to write out", self.w.ev(v), v.w)
        if reg in _HIGH8:
            new = Half.join([(old, 0), (sx.trunc(v, 8), 0), *((old, k) for k in range(2, 8))])
        elif size >= 4:
            new = sx.ext("zext", sx.trunc(v, size * 8), 64)
            self.part.pop(fam, None)
        else:
            self.part[fam] = max(size, self.part.get(fam, 0))
            new = Half.join([(v, k) for k in range(size)] + [(old, k) for k in range(size, 8)])
        self.regs[fam] = new
        self.wrote.append((full, fam))

    # ------------------------------------------------------------------ memory
    def address(self, ins) -> X:
        if ins.memory_segment in (ix.Register.FS, ix.Register.GS):
            raise Stop(f"thread memory at {ins.ip:#x} is not modelled")
        if ins.is_ip_rel_memory_operand:
            return C(ins.ip_rel_memory_address, 64)
        a = C(ins.memory_displacement, 64)
        if ins.memory_base != ix.Register.NONE:
            b = self.getr(ins.memory_base)
            a = sx.add(a if b.w == 64 else sx.trunc(a, 32), b)
        if ins.memory_index != ix.Register.NONE:
            k = self.getr(ins.memory_index)
            a = sx.add(a if k.w == a.w else sx.trunc(a, 32), sx.mul(k, C(ins.memory_index_scale, k.w)))
        return a if a.w == 64 else sx.ext("zext", a, 64)

    def _plain(self, a: X, at: int) -> X:
        """An address with every either-or in it settled for this input."""
        for _ in range(16):
            pick = next((t for t, _ in sx._lin_parts(a)[1].items() if t.op == "ite"), None)
            if pick is None:
                return a
            arm = pick.a[1] if self.w.decide(pick.a[0], at) else pick.a[2]
            a = sx.subst(a, {pick: arm})
        raise Stop(f"the address used at {at:#x} is too tangled")

    def locate(self, a: X, n: int, at: int) -> tuple[str, int, int]:
        """(object, offset in it, address) of n bytes at a."""
        past = self.past and not self._within()
        if past and any(name.startswith("?") for name in a.syms()):
            return NOWHERE, self.w.ev(a), self.w.ev(a)  # it was read where nothing is
        try:
            return self._find(a, n, at)
        except Fault:
            if not past:
                raise
            return NOWHERE, self.w.ev(a), self.w.ev(a)

    def _find(self, a: X, n: int, at: int) -> tuple[str, int, int]:
        w = self.w
        a = self._plain(a, at)
        const, terms = sx._lin_parts(a)
        base = next((t for t, k in terms.items() if k == 1 and t.op == "s" and t.a[0] == "rsp0"), None)
        if base is None:
            words = [t for t, k in terms.items() if k == 1 and t.op == "s" and t.w == 64 and not t.a[0].startswith("?")]
            known = [t for t in words if t.a[0] in w.pointers]
            if len(known) > 1:
                raise Stop(f"the address used at {at:#x} is made of two pointers")
            if known:
                base = known[0]
            elif words and not self.v.span[0] <= sx.signed(const, 64) < self.v.span[1]:
                if len(words) > 1:
                    words = [t for t in words if t.a[0].startswith("[") or t.a[0].startswith("ret")] or words
                raise Discover(words[0].a[0])
        rest = sx._mk_lin(0, {t: k for t, k in terms.items() if t is not base}, 64)
        off = sx.signed(const + w.pick(rest, at), 64)
        if base is None:
            off &= sx.mask(64)
            there = self.v.import_at(off) if off >= FOREIGN else None
            if there is not None:
                k = (off - self.v.abroad) % SPACING
                w.places["&" + there] = off - k
                return "&" + there, k, off
            sec = self.v.section_for(off)
            if sec is None or off + n > sec.end and self.v.section_for(off + n - 1) is None:
                if any(s.addr & ~0xFFF < off + n and off < (s.end + 0xFFF) & ~0xFFF for s in self.v.sections):
                    raise Stop(f"{at:#x} uses address {off:#x}, which is in the program's memory but in none of its sections")
                raise Fault(f"{at:#x} uses address {off:#x}, where the program has nothing")
            return IMAGE, off, off
        name = base.a[0]
        m = _MAKER.match(name)
        if m and m[1] not in SEPARATE and int(re.search(r"\d+", name)[0]) in self.lent:
            raise Stop(f"{show(name)} may point into a local variable")
        if name == "rsp0":
            self.out.low = min(self.out.low, off)
            return (FRAME, off, self.sp0 + off) if off < 8 else (ARGS, off, self.sp0 + off)
        self._valid(base, off, at)
        if not -WINDOW < off < WINDOW:
            raise Stop(f"{at:#x} reaches further from {show(name)} than maid follows")
        return name, off, w.places[name] + off & sx.mask(64)

    def _valid(self, p: X, off: int, at: int) -> None:
        """A followed pointer points somewhere, or the code crashes here."""
        w, name = self.w, p.a[0]
        if name in w.valid:
            return
        lo, hi = self.v.span
        if not w.decide(lt(sx.sub(p, C(LOWEST, 64)), C(HIGHEST - LOWEST, 64), False), at):
            if lo < off + LOWEST and off < hi:  # not a pointer, then: an index from a place in the program
                raise Stop(f"what {at:#x} uses as an address may be a pointer or an index")
            raise Fault(f"{at:#x} follows {show(name)}, which points nowhere")
        v = w.ev(p)
        for other, o in w.places.items():
            if abs(o - v) < 2 * WINDOW:
                raise Stop(f"{show(name)} and {show(other)} point at the same memory")
        if lo - 2 * WINDOW <= v < hi + 2 * WINDOW or self.m.stack_lo - 2 * WINDOW < v < self.m.stack_top + 2 * WINDOW:
            raise Stop(f"{show(name)} points into the program or its stack")
        w.valid.add(name)
        w.places[name] = v

    def _have(self, obj: str, off: int, n: int, addr: int, at: int) -> None:
        """Make sure n bytes of an object exist in this run, in both readings."""
        sh = self.shadow.setdefault(obj, {})
        k = off
        while k < off + n:
            if k in sh:
                k += 1
                continue
            size = 1
            while k + size < off + n and k + size not in sh:
                size += 1
            if obj == IMAGE:
                if any(self.v.got.get(a) for a in range(k & ~7, k + size, 8)):
                    name = self.v.got.get(k)
                    if name is None or size < 8:
                        raise Stop(f"{at:#x} reads part of the address of an import")
                    if name in self.v.weak:
                        self.w.block(f"the program can start without {name}, whose address is 0 then, and maid takes it to be there")
                    size = 8
                    u = C(self.v.import_address(name), 64)
                    sh.update((k + i, (u, i)) for i in range(8))
                    self._poke(obj, k, addr + k - off, 8)
                    k += 8
                    continue
                raw = self.v.constant(k, size)
                if raw is not None:
                    if len(raw) < size:
                        raise Fault(f"{at:#x} uses address {k:#x}, where the program has nothing")
                    x = [(C(b, 8), 0) for b in raw]
                    for a in range(k - 7, k + size) if self.v.words else ():
                        if a in self.v.words:
                            u = C(int.from_bytes(self.v.constant(a, 8), "little"), 64)
                            x[max(0, a - k):a + 8 - k] = [(u, i) for i in range(max(0, k - a), min(8, k + size - a))]
                    sh.update(zip(range(k, k + size), x))
                    self._poke(obj, k, addr + k - off, size)
                    k += size
                    continue
            if obj in (FRAME, NOWHERE) or obj in self.freed:
                u = self.w.unknown({FRAME: "a stack slot nothing was stored in", NOWHERE: BLIND}.get(
                                       obj, "what a block holds after it was given to free"), self.fill if obj == NOWHERE else 0xA5A5_A5A5_A5A5_A5A5, 8 * size, True)
                sh.update((k + i, (u, i)) for i in range(size))
            else:
                have = self.w.cells.setdefault(obj, {})
                i = 0
                while i < size:
                    j = i
                    while j < size and k + j not in have:
                        j += 1
                    if j > i:
                        self.w.cell(obj, k + i, j - i)
                    i = j + 1
                sh.update((k + i, have[k + i]) for i in range(size))
            self._poke(obj, k, addr + k - off, size)
            k += size

    def _poke(self, obj: str, off: int, addr: int, n: int) -> None:
        v = self._num([self.shadow[obj][off + i] for i in range(n)])
        self.m.mem.update(zip(range(addr, addr + n), v.to_bytes(n, "little")))

    def _parts(self, a: X, n: int, at: int, back: bool = False) -> list[tuple[X, int]]:
        """back: to return there."""
        obj, off, addr = self.locate(a, n, at)
        self._have(obj, off, n, addr, at)
        if obj == FRAME and not back and not self.homes.isdisjoint(range(off, off + n)):
            self.w.block("it looks at a return address, which is another one in the program")
        sh = self.shadow[obj]
        if self.w.maybe:
            for k in range(off + n - 1, off - 1, -1):  # the last first: when that one was written, all were
                if sh[k][0] in self.w.maybe:
                    sh[k] = self.w.settle(sh[k][0], at)
        parts = [sh[i] for i in range(off, off + n)]
        if self.entry or self.v.up:
            for x in {x for x, _ in parts if x.w == 64}:
                if "rsp0" in x.syms():
                    self.saw.append(x)
                elif self._places(x):
                    self.saw.append(x)
                    if sum(y is x for y, _ in parts) % 8:
                        self.w.block(_AS_NUMBER)
        if self.entry and obj == IMAGE and any(s.exec and s.contains(off) for s in self.v.mine):
            self.w.block("the reconstruction reads its own code")
        if obj not in (FRAME, ARGS, NOWHERE) and not (obj == IMAGE and self.v.constant(off, 1) is not None):
            self.out.touched.setdefault(obj, set()).update(range(off, off + n))
            self.out.trace.append((True, obj, off, n, None, ""))
        return parts

    def load(self, a: X, n: int, at: int) -> X:
        return Half.join(self._parts(a, n, at))

    def _store(self, a: X, parts: list[tuple[X, int]], at: int, how: str = "") -> None:
        n = len(parts)
        if n > 1:  # a byte that is written by itself can be told from these (compare.Comparison._gap)
            parts = [(C(x.a[0], 64), 0) if x.op == "c" and x.w == 8 else (x, k) for x, k in parts]
        obj, off, addr = self.locate(a, n, at)
        if obj == NOWHERE:
            self.out.astray.append(self.w.syms(a))
        if obj == IMAGE:
            sec = self.v.section_for(off)
            if sec.exec:
                raise Stop(f"{at:#x} writes over code")
            if self.v.constant(off, 1) is not None:
                if not self.past:
                    raise Fault(f"{at:#x} writes to {off:#x}, which cannot be written")
                obj = NOWHERE
                self.out.astray.append(frozenset())
        self._have(obj, off, n, addr, at)
        self.shadow[obj].update((off + i, p) for i, p in enumerate(parts))
        self.m.due.append((addr, self._num(parts).to_bytes(n, "little")))
        if obj == FRAME and self.homes:
            self.homes.difference_update(range(off, off + n))
        elif obj == ARGS:
            self.out.high = max(self.out.high, off + n)
        if self.copying is not None:
            how = self._copied(obj, addr, n) or how
        if obj not in (FRAME, ARGS, NOWHERE):
            self.out.touched.setdefault(obj, set()).update(range(off, off + n))
            self.out.writes.setdefault(obj, {}).update((off + i, p) for i, p in enumerate(parts))
            self.fresh.add(obj)
            self.out.trace.append((False, obj, off, n, parts, how))
            if obj in self.freed:
                self.w.block("it writes to a block of memory it has given back, where another may lie by now")
            if any("rsp0" in x.syms() for x, _ in parts):
                self.w.block("it leaves the address of a local variable where others can find it")

    def store(self, a: X, v: X, at: int) -> None:
        self._store(a, [(v, k) for k in range(v.w // 8)], at)

    def _put_bytes(self, obj: str, off: int, v: X, concrete: bool) -> None:
        self.shadow.setdefault(obj, {}).update((off + k, (v, k)) for k in range(v.w // 8))
        self._poke(obj, off, self.sp0 + off, v.w // 8)

    # ------------------------------------------------------------------ operands
    def width(self, ins, i: int) -> int:
        return self.m.width(ins, i)

    def get(self, ins, i: int, w: int) -> X:
        k = ins.op_kind(i)
        if k == ix.OpKind.REGISTER:
            return self.getr(ins.op_register(i))
        if k == ix.OpKind.MEMORY:
            if ins.memory_segment in (ix.Register.FS, ix.Register.GS):  # the stack canary; Machine reads 0
                if ins.memory_base != ix.Register.NONE or ins.memory_index != ix.Register.NONE:
                    raise Stop(f"thread memory at {ins.ip:#x} is not modelled")
                name = f"fs:{ins.memory_displacement:#x}"
                if ins.memory_displacement != 0x28:
                    self.w.block("it reads thread memory")
                self.w.env.fixed[name] = 0
                return S(name, w)
            return self.load(self.address(ins), w // 8, ins.ip)
        if k in _IMM:
            return C(ins.immediate(i), w)
        raise Stop(f"an operand of {emulate.ix_mnemonic(ins)} at {ins.ip:#x} is not modelled")

    def put(self, ins, i: int, v: X) -> None:
        k = ins.op_kind(i)
        if k == ix.OpKind.REGISTER:
            self.setr(ins.op_register(i), v)
        elif k == ix.OpKind.MEMORY:
            self.store(self.address(ins), v, ins.ip)
        else:
            raise Stop(f"an operand of {emulate.ix_mnemonic(ins)} at {ins.ip:#x} is not modelled")

    # ------------------------------------------------------------------ flags
    # (kind, a, b, result, carry in, flags before): read only when an instruction asks
    def flag(self, f: tuple | None, which: str) -> X:
        """One of c z s o."""
        if f is None or f[0] == "none":
            return self._no_flag(which)
        kind, a, b, r, cin, before = f
        w = r.w if r is not None else 0
        if which == "z" and r is not None:
            return eq(a, b) if kind == "sub" and cin is None else eq(r, C(0, w))
        if which == "s" and r is not None:
            return sign(r)
        if kind == "logic":
            return C(0, 1)
        if kind in ("sub", "dec"):
            if which == "o":
                return sign(sx.bitop("and", sx.bitop("xor", a, b), sx.bitop("xor", a, r)))
            if kind == "dec":
                return self.flag(before, "c")
            c = lt(a, b, False)
            return c if cin is None else sx.lor(c, sx.land(eq(a, b), cin))
        if kind in ("add", "inc"):
            if which == "o":
                return sign(sx.bitop("and", sx.bitop("xor", a, r), sx.bitop("xor", b, r)))
            if kind == "inc":
                return self.flag(before, "c")
            c = lt(r, a, False)
            return c if cin is None else sx.lor(c, sx.land(eq(r, a), cin))
        if kind in ("shl", "lshr", "ashr"):  # b: the count, a constant
            n = b.a[0]
            if which == "c" and 0 < n <= w:
                k = w - n if kind == "shl" else n - 1
                return sx.trunc(sx.shift("lshr", a, C(k, w)), 1)
            if which == "o" and n == 1:
                if kind == "ashr":
                    return C(0, 1)
                return sign(a) if kind == "lshr" else sx.bitop("xor", sign(r), sign(a))
        if kind == "carry":  # set on its own: the rest stay
            return b if which == "c" else self.flag(before, which)
        if kind == "mul" and which in "co":
            return b
        if kind in ("float", "given") and which in "cz":
            return a if which == "c" else b
        if kind == "float":
            return C(0, 1)
        return self._no_flag(which)

    def _no_flag(self, which: str) -> X:
        v = self.m.flags[{"c": "cf", "z": "zf", "s": "sf", "o": "of"}[which]]
        return self.w.unknown("a processor flag nothing set", v, 1, True)

    def cond(self, cc) -> X:
        f, name = self.flags, _CC[cc]
        negate = name in ("no", "ae", "ne", "a", "ns", "ge", "g", "np")
        name = {"no": "o", "ae": "b", "ne": "e", "a": "be", "ns": "s", "ge": "l", "g": "le", "np": "p"}.get(name, name)
        cmp_ = f is not None and f[0] in ("sub", "dec") and f[4] is None
        if name == "p":
            v = sx.land(f[1], f[2]) if f and f[0] == "float" else self.w.unknown("the parity flag", self.m.flags["pf"], 1)
        elif name == "b":
            v = self.flag(f, "c")
        elif name == "e":
            v = self.flag(f, "z")
        elif name == "be":
            v = sx.lnot(lt(f[2], f[1], False)) if cmp_ and f[0] == "sub" else sx.lor(self.flag(f, "c"), self.flag(f, "z"))
        elif name == "l":
            v = lt(f[1], f[2], True) if cmp_ else sx.bitop("xor", self.flag(f, "s"), self.flag(f, "o"))
        elif name == "le":
            if cmp_:
                v = sx.lnot(lt(f[2], f[1], True))
            elif f is not None and f[0] == "logic":
                v = lt(f[3], C(1, f[3].w), True)
            else:
                v = sx.lor(self.flag(f, "z"), sx.bitop("xor", self.flag(f, "s"), self.flag(f, "o")))
        else:
            v = self.flag(f, name)
        return sx.lnot(v) if negate else v

    # ------------------------------------------------------------------ the run
    def go(self, start: int) -> Side:
        out, m, pc, depth = self.out, self.m, start, 0
        import time
        deadline = time.monotonic() + self.limits.seconds
        try:
            while True:
                if pc == m.ret_sentinel:
                    self._leave()
                    out.how = "returned"
                    break
                if self.entry and self.own[0] <= pc < self.own[1]:
                    if pc != self.own[0]:
                        raise Stop(f"the reconstruction goes into the function it is to rebuild, at {pc:#x}")
                    pc = self.entry  # what the program calls there is the reconstruction now
                if out.steps >= self.limits.insns or out.steps & 255 == 255 and time.monotonic() > deadline:
                    out.long = True
                    raise Stop(f"ran {out.steps} instructions without coming back")
                name = self.v.externs.get(pc)
                if name in self.v.own:
                    pc = self._stand_in(name, m.sp)
                    if pc is None:
                        pc, depth = self._ret(0), max(0, depth - 1)
                    continue
                if name is not None:  # a jump to an import: it returns to our caller
                    if self._import(name, pc):
                        out.how = "ended"
                        break
                    pc = self._ret(0)
                    depth = max(0, depth - 1)
                    continue
                ins = m.fetch(pc)
                out.steps += 1
                out.ran.add(pc)
                self.wrote.clear()
                nxt = self._insn(ins)
                if nxt == "ended":
                    out.how = "ended"
                    break
                if isinstance(nxt, tuple):  # done here: Machine does not follow these
                    pc = nxt[0]
                    continue
                pc, depth = m.step(ins, depth)
                self._check(ins)
        except Fault as e:
            out.how, out.why, out.trapped, out.within = "faulted", str(e), isinstance(e, Trap), self._within()
        except Disagree as e:
            out.why = f"{e} (a fault in maid)"
        except Stop as e:
            out.why = str(e)
        out.result = self.regs["rax"]
        out.xmm0 = Half.join(self.xmm["xmm0"][:8])
        return out

    def _leave(self) -> None:
        """At the return: every register read both ways, and the caller's own put back."""
        for r, x in self.regs.items():
            if self.w.ev(x) != self.m.regs[getattr(ix.Register, r.upper())]:
                raise Disagree(f"the two readings differ on what {r} holds at the end")
        for r, x in _XMM.items():
            if self._num(self.xmm[x]) != self.m.regs[r] & sx.mask(128):
                raise Disagree(f"the two readings differ on what {x} holds at the end")
        for r in KEPT:
            if self.regs[r] is not self.found[r]:
                self.w.block(f"{r} is not put back, which C cannot say")
        if self.regs["rsp"] is not sx.add(S("rsp0"), C(8, 64)):
            self.w.block("the stack is not left as it was found, which C cannot say")

    def _check(self, ins) -> None:
        m, w = self.m, self.w
        if m.due:
            raise Disagree(f"the two readings of {emulate.ix_mnemonic(ins)} at {ins.ip:#x} differ on a store")
        for full, fam in self.wrote:
            have = self._num(self.xmm[fam]) if fam in self.xmm else w.ev(self.regs[fam])
            if w.other_nan and fam in self.xmm:
                m.regs[full], w.other_nan = have, False
            if have != m.regs.get(full, 0) & sx.mask(128 if fam in self.xmm else 64):
                raise Disagree(f"the two readings of {emulate.ix_mnemonic(ins)} at {ins.ip:#x} differ in {fam}")

    def _agree(self, ins, c: X) -> bool:
        """The way a condition goes, checked against Machine's flags."""
        v = self.w.decide(c, ins.ip)
        if v != self.m.cond(ins.condition_code):
            raise Disagree(f"the two readings of {emulate.ix_mnemonic(ins)} at {ins.ip:#x} differ on where it goes")
        return v

    def _seen(self, ins, taken: bool) -> None:
        if not self.entry and self.own[0] <= ins.ip < self.own[1]:
            self.out.branches.add((ins.ip, taken))

    def _insn(self, ins):
        """The instruction's effect on the expressions. None: Machine takes the same step next."""
        reads, bases = self.v.reads.get(ins.ip) or self._reads(ins)
        self.before = {r: self._read(r, size) for r, size in reads if size < 8 and r in self.regs}
        saw, self.saw = [x for r, size in reads for x in ([self._read(r, size)] if r in self.regs else {x for x, _ in self.xmm[r]})], []
        number = _AS_NUMBER if self.entry else _MOVES
        if bases and (at := self._places(*(self.regs[r] for r in bases))) and (
                self._places(self.address(ins)) != at or ins.mnemonic == ix.Mnemonic.LEA and self.width(ins, 0) != 64):
            self.w.block(number)
        out = self._do(ins)
        if (saw or self.saw) and self._places(*saw, *self.saw) and not self._address(ins, reads):
            self.w.block(number)
        self.out.root |= ins.mnemonic in (ix.Mnemonic.SQRTSD, ix.Mnemonic.SQRTSS)
        if self.entry and self.v.locals is not None:
            self._between(ins, [*saw, *self.saw])
        return out

    def _reads(self, ins) -> tuple:
        """(the registers an instruction reads as numbers, each with how many bytes of it; those it makes an address of)."""
        info = _INFO.info(ins)
        at = (ins.memory_base, ins.memory_index) if any(ins.op_kind(i) == ix.OpKind.MEMORY for i in range(ins.op_count)) else ()
        inner = {emulate._rinfo(r)[0] for r in (*at, *(r for m in info.used_memory() for r in (m.base, m.index)))}
        inner -= {emulate._rinfo(ins.op_register(i))[0] for i in range(ins.op_count)
                  if ins.op_kind(i) == ix.OpKind.REGISTER and info.op_access(i) in emulate._READS}  # as in xor rax, [rax]
        reads = {}
        for u in info.used_registers():
            full, size = emulate._rinfo(u.register)
            fam = _FULL.get(full) or _XMM.get(full)
            if fam and u.access in emulate._READS and full not in inner:
                reads[fam] = min(size, reads.get(fam, 16))
        if ins.mnemonic in _SELF and ins.op_kind(0) == ins.op_kind(1) == ix.OpKind.REGISTER and ins.op_register(0) == ins.op_register(1):
            reads = {}
        bases = [_FULL[f] for r in at if (f := emulate._rinfo(r)[0]) in _FULL and ins.mnemonic != ix.Mnemonic.NOP]
        got = self.v.reads[ins.ip] = tuple(reads.items()), tuple(bases)
        return got

    def _read(self, r: str, size: int) -> X:
        """What an instruction gets of a register it reads size bytes of; the whole when that is a part of an address."""
        x = self.regs[r]
        if size <= self.part.get(r, 0):
            return C(0, 8)  # not a part of what the whole register held before
        return x if size == 8 or x.op in ("c", "lin", "ite") else sx.trunc(x, 8 * size)

    def _places(self, *xs: X) -> frozenset:
        """What of the reconstruction's own (View.place) these hold the address of. With a number added that leads
        away from it, None is among them."""
        out, memo = frozenset(), self.v.placed
        for x in xs:
            got = memo.get(x)
            if got is None:
                got = self._places(*sx._kids(x)) if x.op not in "cs" else frozenset()
                if x.w == 64 and x.op in ("c", "lin"):
                    at = self.v.place(x.a[0])
                    if at is not None:
                        got |= {at}
                    elif got and LOWEST <= x.a[0] <= (1 << 64) - LOWEST:
                        got |= {None}
                memo[x] = got
            out |= got
        return out

    def _address(self, ins, reads) -> bool:
        """Whether an instruction that was given such an address keeps it whole and says nothing of where it is."""
        if any(self._places(x) for x in self.before.values()):
            return False
        mn = ins.mnemonic
        if mn in _PASS_ON or ins.condition_code != CC.NONE:
            return mn not in _LANES or ins.immediate(ins.op_count - 1) in _LANES[mn]
        if mn not in _REACH:
            return False
        a, b, r = self.flags[1:4]
        p, q = self._places(a), self._places(b)
        if mn == ix.Mnemonic.TEST:
            return a is b
        if None in p | q or len(p | q) != 1:
            return False
        if mn == ix.Mnemonic.CMP:
            if p == q:
                return self._one_constant(a, b)
            other = b if p else a
            if other.op != "c" and self.entry and any(s.addr in p | q for s in self.v.mine):  # the program has it elsewhere
                text = "it compares an address it is given with that of a constant the source defines itself"
                self.w.block(text)
                self.w.unsure.setdefault(text)
            return self._pointer(other)
        return self._places(r) == p | q or p == q and mn == ix.Mnemonic.SUB and self._one_constant(a, b)

    def _one_constant(self, a: X, b: X) -> bool:
        """Whether two addresses that lie together in what the source defines are of one thing there: every constant with a name has a
        section of its own (rebuilt._FLAGS), but texts lie side by side, and so do the labels in a function."""
        if not self.entry:
            return True
        lo, hi = sorted(sx._lin_parts(x)[0] for x in (a, b))
        s = next((s for s in self.v.mine if s.contains(lo)), None)
        if s is None:
            return True
        if "S" in (s.flags or ""):
            text = self.v.text(lo)
            return text is not None and hi - lo <= len(text)
        return not s.exec or a is b and lo == s.addr

    def _pointer(self, x: X) -> bool:
        """Whether x is NULL or its like, or as it was given but for a few bytes: comparing it with an address says nothing of where that is."""
        if x.op == "ite":
            return all(self._pointer(y) for y in x.a[1:])
        if x.op == "c":
            return not LOWEST <= x.a[0] <= (1 << 64) - LOWEST
        const, terms = sx._lin_parts(x)
        return x.w == 64 and not LOWEST <= const <= (1 << 64) - LOWEST and list(terms.values()) == [1] and next(iter(terms)).op == "s"

    def _between(self, ins, saw: list[X]) -> None:
        """What the source, compiled as it stands, does with the addresses of its local variables but use them: another
        compiler puts them elsewhere."""
        f = self.flags
        if ins.condition_code in (CC.E, CC.NE) and f is not None and f[0] == "sub" and f[1] is f[2] and "rsp0" in f[1].syms():
            if not self._one_local(f[1], f[2], True):
                self.w.block(_LOCALS)
        if not any("rsp0" in x.syms() for x in saw) or ins.condition_code != CC.NONE:
            return
        mn = ins.mnemonic
        if mn in (ix.Mnemonic.SUB, ix.Mnemonic.CMP):
            a, b = f[1:3]
            if "rsp0" in b.syms() and ("rsp0" not in a.syms() or not self._one_local(a, b)):
                self.w.block(_LOCALS)
        elif mn not in _PASS_ON and mn not in _REACH and mn != ix.Mnemonic.LEA or mn == ix.Mnemonic.TEST and f[1] is not f[2]:
            if not (mn == ix.Mnemonic.AND and ins.op_kind(0) == ix.OpKind.REGISTER and ins.op_register(0) == ix.Register.RSP):
                self.w.block(_LOCALS)

    def _one_local(self, a: X, b: X, equal: bool = False) -> bool:
        """Whether two addresses on the stack are sure to be of the same variable, in it or just past its end. equal: they are the
        same, which the end of one variable and the beginning of the next may be too."""
        if a.w != 64 or any(sx._lin_parts(x)[1].get(S("rsp0")) != 1 for x in (a, b)):
            return False
        low = on_stack(self.regs["rsp"])
        active = [f for f in self.frames if low is None or f[0] >= low]
        spans = []
        for k, (ret, entry) in enumerate(active):
            known = self.v.locals.get(entry)
            if known is None:  # the program's own code, whose frame is as it is
                spans.append((active[k + 1][0] + 8 if k + 1 < len(active) else low or ret, ret + 8))
            else:
                spans += [(ret + 8 + off, ret + 8 + off + size) for off, size in known]
        p, q = ({k for k, (lo, hi) in enumerate(spans) if lo <= sx.signed(sx._lin_parts(x)[0], 64) <= hi} for x in (a, b))
        return bool(p & q) and not (equal and len(p) > 1)

    def _do(self, ins):
        mn = ins.mnemonic
        if ins.ip not in self.v.loose:
            self._aligned(ins)
        f = DO.get(mn)
        if f is not None:
            return f(self, ins)
        if ins.condition_code != CC.NONE:
            name = emulate.ix_mnemonic(ins)
            if ins.is_jcc_short_or_near:
                self._seen(ins, self._agree(ins, self.cond(ins.condition_code)))
                return None
            c = self.cond(ins.condition_code)
            if self.w.ev(c) != self.m.cond(ins.condition_code):
                raise Disagree(f"the two readings of {name} at {ins.ip:#x} differ")
            c = C(1, 1) if c in self.w.holds else C(0, 1) if sx.lnot(c) in self.w.holds else c
            if name.startswith("set"):
                self.put(ins, 0, sx.ext("zext", c, 8))
                return None
            if name.startswith("cmov"):
                w = self.width(ins, 0)
                self.setr(ins.op_register(0), sx.ite(c, self.get(ins, 1, w), self.get(ins, 0, w)))
                return None
        raise Stop(f"{emulate.ix_mnemonic(ins)} at {ins.ip:#x} is not modelled")

    def _aligned(self, ins) -> None:
        """An instruction that takes 16 bytes of memory at once crashes unless they lie at a multiple of 16, but for a few."""
        if ins.mnemonic in _ANYWHERE or ins.encoding != ix.EncodingKind.LEGACY or ix.MemorySizeInfo(ins.memory_size).size != 16 \
                or not any(ins.op_kind(i) == ix.OpKind.MEMORY for i in range(ins.op_count)):
            self.v.loose.add(ins.ip)
            return
        const, terms = sx._lin_parts(self._plain(self.address(ins), ins.ip))
        for t, k in list(terms.items()):
            if k == 1 and t.op == "s" and (t.a[0] == "rsp0" or _ROUND.fullmatch(t.a[0])):
                const += 8 * (t.a[0] == "rsp0")
                del terms[t]
        low = sx.bitop("and", sx._mk_lin(const & 15, terms, 64), C(15, 64))
        if not self.past and not self.w.decide(eq(low, C(0, 64)), ins.ip):
            raise Fault(f"{ins.ip:#x} takes 16 bytes at an address that is not a multiple of 16")

    # ------------------------------------------------------------------ calls
    def _ret(self, extra: int) -> int:
        """Leave the current function: where to. For an import reached by a jump, which Machine never runs."""
        t = Half.join(self._parts(self.regs["rsp"], 8, 0, True))
        if t.op != "c":
            raise Stop("a return address was written over")
        self.regs["rsp"] = sx.add(self.regs["rsp"], C(8 + extra, 64))
        self.m.sp = self.m.sp + 8 + extra
        return t.a[0]

    def _stand_in(self, name: str, sp: int) -> int | None:
        """Where maid's own version of the function is, or None when this call is to be left out. sp: where it
        finds its return address."""
        self.v.stood_in.add(name)
        self.stood = (self.stood[0] + 1, sp, name)
        self.copying = [sp, name, self.w.ev(self.regs["rsi"]), None, 0] if name in _COPIERS else None
        if self.stood[0] not in self.skip:
            return self.v.own[name]
        x = self.w.unknown(f"what {name} {UNREAD}", self.fill, 64)
        self.regs["rax"], self.m.regs[ix.Register.RAX] = x, self.w.ev(x)
        self.stood, self.copying = (self.stood[0], 0, ""), None
        return None

    def _copied(self, obj: str, addr: int, n: int) -> str:
        """n bytes written at addr, when a stand-in that copies wrote them: what to call that in the trace. Where the
        two places overlap, the library's own may do anything."""
        sp, name, source, first, count = self.copying
        if obj == FRAME and addr <= sp:
            return ""  # its own variables, and where it returns to
        first = addr if first is None else min(first, addr)
        self.copying[3:] = first, count + n
        if source < first + count + n and first < source + count + n:
            self.w.block(f"{name} is given memory that overlaps, and what it does then is open")
        return name

    def _within(self) -> int:
        """The call to a stand-in the code is in now, when it is one that only looks at memory; or 0."""
        k, sp, name = self.stood
        return k if name in ONLY_LOOKS and self.m.sp <= sp else 0

    def _import(self, name: str, at: int) -> bool:
        """A call that leaves the program. True when it does not come back."""
        w, name = self.w, name.split("@")[0]
        regs = [self.regs[r] for r in SYSV]
        if name in COPIES:
            self._copy(name, regs, at)
            return False
        if name == "__errno_location":
            self._leaves(name, True, False)
            self.regs["rax"] = C(self.v.import_address(ERRNO[1:]), 64)
            self.m.regs[ix.Register.RAX] = self.regs["rax"].a[0]
            return False

        def fmt(k: int) -> str | None:
            raw = self.v.text(regs[k].a[0]) if k < len(regs) and regs[k].op == "c" else None
            text = raw.decode("latin-1") if raw is not None else None
            return text if text is not None and libsigs.plain(text) else None

        n, exact = libsigs.takes(name, fmt)
        floats = [Half.join(self.xmm[f"xmm{i}"][:8]) for i in range(8)]
        rest = [], []
        if name in FLOATS:
            n, exact, args = 0, True, floats[:FLOATS[name]]
        elif name in ("open", "open64", "openat", "openat64") and n and regs[n - 1].op == "c":
            n, exact = n + (regs[n - 1].a[0] & 0o100 != 0 or regs[n - 1].a[0] & 0o20200000 == 0o20200000), True
        if name not in FLOATS:
            args = regs[:n or 0]
            f = libsigs.format_at(name)
            reals = 0
            if f is not None and libsigs.stores(fmt(f)):
                w.block(f"{name} is given a format that maid does not follow or that may write to memory")
            if exact and f is not None:
                reals = libsigs.conversions(fmt(f))[1]
                args += floats[:reals]
                al = sx.trunc(self.regs["rax"], 8)
                if reals and (al.op != "c" or al.a[0] < reals):
                    w.block(f"{name} is not told that it is given floating-point numbers, as when its declaration has no `...`")
            elif not exact:  # the low byte of rax says whether any are floating point, of a call that may take more
                al = sx.trunc(self.regs["rax"], 8)
                rest = regs[n or 0:], [] if n is not None and al.op == "c" and al.a[0] == 0 else floats
            if (n or 0) > len(regs) or reals > len(floats):
                w.block(f"{name} takes arguments on the stack here")
        plain = name[2:-4] if name.startswith("__") and name.endswith("_chk") else name
        if plain in _CHK and plain != name:  # the same call, with room checked
            count, room = (regs[i] for i in fills.ROOM.get(plain, (0, 0)))
            if plain in FILLS and (plain not in fills.ROOM or count.op != "c" or room.op != "c" or count.a[0] > room.a[0]):
                w.block(f"{name} may stop the program for want of room")
            args = [x for i, x in enumerate(args) if i not in _CHK[plain]]
            name = plain
        binary = name.startswith("__isoc23_strto") and (args[2].op != "c" or args[2].a[0] & 0xFFFF_FFFF in (0, 2))
        name = ALIASES.get(name, name)
        k, stream, short = SHORTER.get(name, (0, "", ""))
        if stream and self.v.standard.keys() & args[k].syms():
            while args[k].op == "ite":  # `f ? stdout : stderr`
                c, p, q = args[k].a
                args[k] = p if w.decide(c, at) else q
            if args[k].op == "s" and self.v.standard.get(args[k].a[0]) == stream:
                name, args = short, args[:k] + args[k + 1:]
        if name in _STDIO and any(k in self.out.writes.get(o, ()) for o, k in self.v.streams):
            text = f"the program puts another file in stdin, stdout or stderr before it calls {name}, which maid does not follow"
            w.block(text)
            w.unsure.setdefault(text)
        if self._prints_nothing(name, args):
            to = args[STREAMS[name]] if name in STREAMS else None
            if to is not None and not self.entry:
                w.idle.add(to)
            elif to is not None and to not in w.idle and not (to.op == "s" and to.a[0] in self.v.standard):
                w.block(f"it calls {name} to print nothing, which crashes for a file that is NULL, and the original does not")
            self._leaves(name, False, False)
            return False
        if name in _VA_LIST:
            w.block(f"what {name} does to the argument list it is given is not modelled")
        if name == "gettimeofday" and (args[1].op != "c" or args[1].a[0]):
            w.block("what gettimeofday writes about the time zone is not modelled")
        if any("rsp0" in x.syms() for x in (args[:1] if name in INTO_FIRST else args)):
            self.lent.add(len(self.out.events) + 1)
        block, was = self._free(args[0], at) if name == "free" else ("", {})
        self._event(name, args, rest)
        if name in INTO_FIRST or name in _KEEPS or not (name in FILLS or name in FIXED or name in SCALAR or name in HARMLESS
                                                         or name in libsigs.ONLY_READS):
            self.out.trace += [(None, o, 0, 0, [], "") for o in sorted(w.syms(*args, *rest[0]))]
        self.out.events[-1].freed, self.out.events[-1].binary = was, binary
        if (only := fills.vain(name, [w.ev(x) for x in args], self.v.text)) is not None:
            w.vain[f"ret{len(self.out.events)}:{name}"] = only
        if name in ("malloc", "calloc"):
            self.out.sizes[f"ret{len(self.out.events)}:{name}"] = args[0] if name == "malloc" else sx.mul(args[0], args[1])
        if block:
            if not self._made(block) or self._kept(block):
                self.others = len(self.out.events)
            self.freed.add(block)
            self.shadow[block] = {}
        if name in FILLS or name in FIXED:
            self._fill(name, args, at)
        elif name not in SCALAR and name not in FLOATS and name not in libsigs.ONLY_READS and name not in HARMLESS:
            w.block(f"what {name} writes is not modelled")
        if name in STREAMS and STREAMS[name] < len(args):
            self.out.streams.update(w.syms(args[STREAMS[name]]))
        if name in STREAMS or name in _STDIO:
            self.out.streams.update(self.v.standard)
        if any(name in VARIABLES.get(v, ()) for v in (*self.v.got.values(), *self.v.copied.values())):
            w.block(f"{name} changes a variable of the C library that the program looks at")
        if name in HANDLERS:
            w.block(f"{name} may run a signal handler of the program")
        if name in BLOCKS:  # NULL, or a place in memory at a multiple of 16; and it is none of those there are already
            k = len(self.out.events)
            r = f"ret{k}:{name}"
            x = w.symbol(r, 64)
            none = eq(x, C(0, 64))
            new = FIRST_OBJECT + SPACING * (500 + k)
            w.expect(r, sx.lor(none, lt(sx.sub(x, C(LOWEST, 64)), C(HIGHEST - LOWEST, 64), False)), lambda v: new)
            w.expect(r, eq(sx.bitop("and", x, C(15, 64)), C(0, 64)), lambda v: v & ~15)
            if name in ("malloc", "calloc"):  # none is larger than what a program can address: an int below zero, made longer
                for one, two in ((args[0], C(1, 64)),) if name == "malloc" else (args[:2], args[1::-1]):
                    if one.op != "c":  # (none of something large is not much)
                        few = lt(one, C((1 << 47) // max(1, two.a[0] if two.op == "c" else 1), 64), False)
                        w.expect(r, sx.lor(none, sx.lor(few, eq(two, C(0, 64)))), lambda v: 0)
            if self.others:
                self.out.reused.add(r)
            for other in [o for o in w.values if self._made(o) and self._made(o) < k and o not in self.freed][-16:]:
                if self._made(other) > self.others or not self._kept(other):  # or that call may have been given this very block
                    w.expect(r, sx.lor(none, sx.lnot(eq(x, S(other, 64)))), lambda v: new)
        if name not in _NO_ERRNO:
            self._errno(name, at)
        if name.lstrip("_") in _NORET:
            return True
        self._leaves(name, name not in libsigs.VOID, name in FLOAT_RESULT)
        given = None
        if name in _GIVES_FIRST:
            given = args[0]
        elif name in ("fgets", "getcwd") and not (args[0].op == "c" and args[0].a[0] == 0):
            given = sx.ite(eq(self.regs["rax"], C(0, 64)), C(0, 64), args[0])
        if given is not None:
            self.regs["rax"] = given
            self.m.regs[ix.Register.RAX] = w.ev(given)
        return False

    @staticmethod
    def _made(o: str) -> int:
        """Which call gave the program this block of memory, counted from 1; 0 for anything else."""
        return int(o[3:].split(":")[0]) if _MAKER.fullmatch(o) and o.split(":")[-1] in BLOCKS else 0

    def _kept(self, block: str) -> bool:
        """Whether the address of a block was stored outside the stack, or given to a call that may keep it."""
        return any(o == block if load is None else not load and any(block in self.w.syms(x) for x, _ in parts) for load, o, _, _, parts, _ in self.out.trace)

    def _prints_nothing(self, name: str, args: list[X]) -> bool:
        """printf("") and its like: every compiler leaves such a call out."""
        def empty(x: X) -> bool:
            return x.op == "c" and self.v.text(x.a[0]) == b""

        if name in ("printf", "fprintf"):
            f, more = args[name == "fprintf"], args[(name == "fprintf") + 1:]
            return empty(f) or len(more) == 1 and empty(more[0]) and f.op == "c" and self.v.text(f.a[0]) == b"%s"
        return name == "fputs" and empty(args[0]) or name == "fwrite" and any(x.op == "c" and not x.a[0] for x in args[1:3])

    def _errno(self, name: str, at: int) -> None:
        """A call that may set errno, or leave it as it was. When it fails it sets it, and never to 0."""
        w, k, where = self.w, len(self.out.events), self.v.import_address(ERRNO[1:])
        self._have(ERRNO, 0, 4, where, at)
        new, done = f"out{k}:errno+0x0", f"out{k}:set errno"
        chosen, got, small = w.input.chosen, f"ret{k}:{name}", name in FILES or name in ZERO
        if new not in w.values:  # one of the numbers there are, at first, and now and then a call that fails
            chosen.setdefault(new, 1 + w.input.value(new, 32) % 133)
            if got not in w.values and got not in chosen and (small or name in FRESH):
                if (w.input.seed + k) % 3 == 1:
                    chosen[got] = 0 if name in FRESH else sx.mask(32)
                elif small:
                    chosen[got] = 0 if name in ZERO else 2 + k
        u, c = w.symbol(new, 32), w.symbol(done, 1)
        w.expect(new, sx.lnot(eq(u, C(0, 32))), lambda v: 2)
        if small or name in COUNTS or name in FRESH:
            r = w.symbol(got, 64)
            r = sx.trunc(r, 32) if small else r
            w.expect(done, sx.lor(sx.lnot(eq(r, C(0 if name in FRESH else -1, r.w))), c), lambda v: 1)
        x = sx.ite(c, u, Half.join([self.shadow[ERRNO][i] for i in range(4)]))
        for part in (self.shadow, self.out.writes):
            part.setdefault(ERRNO, {}).update((i, (x, i)) for i in range(4))
        self.fresh.add(ERRNO)
        self._poke(ERRNO, 0, where, 4)

    def _free(self, x: X, at: int) -> tuple[str, dict]:
        """The object a block given to free is, and what had been written in it: what is in there from now on
        nobody knows, and what the compiler did not bother to write before is no difference."""
        x = self._plain(x, at)
        if x.op == "c" and not x.a[0]:
            return "", {}
        base = [t for t, k in sx._lin_parts(x)[1].items() if k == 1 and t.op == "s"]
        known = [t for t in base if t.a[0] in self.w.pointers] or base
        if len(known) != 1 or known[0].a[0][0] in "?~" or known[0].a[0] == "rsp0":
            self.w.block("what free is given is not known")
            return "", {}
        obj = known[0].a[0]
        if obj not in self.w.valid and not self._made(obj) and not self.w.decide(
                sx.lor(eq(x, C(0, 64)), lt(sx.sub(x, C(LOWEST, 64)), C(HIGHEST - LOWEST, 64), False)), at):
            raise Fault(f"free at {at:#x} is given {show(obj)}, which points nowhere")
        self.out.touched.setdefault(obj, set())
        self.out.trace.append((False, obj, 0, 0, [], "free"))
        self.fresh.discard(obj)
        self.snap.pop(obj, None)
        return obj, self.out.writes.pop(obj, {})

    def _event(self, name: str, args: list[X], rest: tuple[list[X], list[X]]) -> None:
        for o, v in self.out.writes.items():
            if o in self.fresh:  # written to since the last call
                self.kept += len(v)
                self.snap[o] = dict(v)
        self.fresh.clear()
        if self.kept > KEPT_BYTES:
            raise Stop("too much was written before too many calls")
        self.out.events.append(Event(name, args, rest, dict(self.snap),
                                     dict(self.shadow.get(FRAME, {})), self.since, len(self.w.path)))

    def _leaves(self, name: str, result: bool, real: bool) -> None:
        """The registers after a call that left the program: its result, and nothing else to rely on."""
        w, k = self.w, len(self.out.events)
        for r in sx.CALLER_SAVED:
            if r == "rax" and result and not real:
                self.regs[r] = w.symbol(f"ret{k}:{name}", 64)
            else:
                self.regs[r] = w.unknown(f"what {name} leaves in {r}", 0xDEAD0000 + k, 64, True)
            self.m.regs[getattr(ix.Register, r.upper())] = w.ev(self.regs[r])
        for i in range(16):
            if i == 0 and real:
                low = w.symbol(f"ret{k}:{name}", 64)
            else:
                low = w.unknown(f"what {name} leaves in xmm{i}", 0, 64, True)
            high = w.unknown(f"what {name} leaves in xmm{i}", 0, 64, True)
            self.xmm[f"xmm{i}"] = [(low, b) for b in range(8)] + [(high, b) for b in range(8)]
            self.m.regs[getattr(ix.Register, f"ZMM{i}")] = w.ev(low)
        self.flags = None

    def _fill(self, name: str, args: list[X], at: int) -> None:
        """What such a call may have put in memory: any bytes, the same for both sides, as far as it wrote."""
        w, k = self.w, len(self.out.events)
        if name in FIXED:
            where, n = FIXED[name]
            to = args[where]
            if to.op == "c" and not to.a[0] or "rsp0" not in to.syms() and w.decide(eq(to, C(0, 64)), at):
                return
        else:
            where, sizes = FILLS[name]
            to, n = args[where], 1
            for i in sizes:
                if args[i].op != "c":
                    w.block(f"how many bytes {name} may write depends on the input")
                    return
                n *= sx.signed(args[i].a[0], 32) if name == "fgets" else args[i].a[0]
            if n < 0:
                w.block(f"{name} is given a size below zero")
                return
            if n > fills.MOST:
                w.block(f"{name} may write more bytes than maid follows")
                return
            if name == "recvfrom" and (args[4].op != "c" or args[4].a[0]):
                w.block("what recvfrom writes about the sender is not modelled")
            if n == 0 or name == "getcwd" and to.op == "c" and not to.a[0]:  # it gives back memory of its own
                return
        r = f"ret{k}:{name}"
        known, result = r in w.values, w.symbol(r, 64)
        said = fills.expected(name, args, result)
        if said is not None and (not known or w.ev(said[0])):
            w.expect(r, *said)

        def got() -> X:
            return w.symbol(f"got{k}:{name}", 64)

        try:
            obj, off, addr = self._find(to, n, at)
        except Fault:
            if name in fills.KERNEL or not w.decide(fills.written(name, args, result, 0, n, got), at):
                return
            raise
        self._have(obj, off, n, addr, at)
        parts = []
        for i in range(n):
            new, old = (w.symbol(f"out{k}:{name}+{i & ~7:#x}", 64), i & 7), self.shadow[obj][off + i]
            c = fills.written(name, args, result, i, n, got)
            x = sx.ite(c, Half.byte(new), Half.byte(old))
            if x.op == "ite":
                w.maybe[x] = c, new, old, r, i
                parts.append((x, 0))
            else:
                parts.append(new if c.op == "c" and c.a[0] else old if c.op == "c" else (x, 0))
        self._store(to, parts, at)
        addr, data = self.m.due.pop()
        self.m.mem.update(zip(range(addr, addr + n), data))

    def _copy(self, name: str, regs: list[X], at: int) -> None:
        """memcpy and its like, as the bytes they move."""
        zero = "zero" in name
        size = regs[1 if zero else 2]
        if name.endswith("_chk") and self.w.decide(lt(regs[3], size, False), at):
            raise Fault(f"{name} at {at:#x} stops the program: there is less room than bytes to write")
        n = self.w.pick(size, at)
        if n >= HIGHEST:
            raise Fault(f"{name} at {at:#x} moves {n:#x} bytes, more than there is memory")
        if n > 1 << 16:
            raise Stop(f"{name} at {at:#x} moves more bytes than maid follows")
        dst = regs[0]
        if not n and any(not self.w.ev(x) for x in regs[:1 if zero or "set" in name else 2]):
            self.out.nothing = True
        if n:
            if zero or "set" in name:
                b = C(0, 8) if zero else sx.trunc(regs[1], 8)
                parts = [(b, 0)] * n
            else:
                parts = self._parts(regs[1], n, at)
                if "move" not in name and 0 < abs(self.w.ev(dst) - self.w.ev(regs[1])) < n:
                    self.w.block(f"{name} is given memory that overlaps, and what it does then is open")
            self._store(dst, parts, at, "memcpy" if "pcpy" in name or "memcpy" in name else "")
            addr, data = self.m.due.pop()
            self.m.mem.update(zip(range(addr, addr + n), data))
        k = 0xDEAD1000
        for r in sx.CALLER_SAVED:
            if r == "rax" and not zero:
                self.regs[r] = sx.add(dst, C(n if "pcpy" in name else 0, 64))
            else:
                self.regs[r] = self.w.unknown(f"what {name} leaves in {r}", k, 64, True)
            self.m.regs[getattr(ix.Register, r.upper())] = self.w.ev(self.regs[r])
        self.flags = None

    def call(self, ins):
        k = ins.op_kind(0)
        if k in sx._BRANCH:
            t = ins.near_branch_target
        elif k == ix.OpKind.MEMORY and ins.is_ip_rel_memory_operand and ins.ip_rel_memory_address in self.v.got:
            t = None
            name = self.v.got[ins.ip_rel_memory_address]
        else:
            x = self._plain(self.get(ins, 0, 64), ins.ip)
            if x.op != "c":
                self._event(POINTER_CALL, [x], ([self.regs[r] for r in SYSV], [Half.join(self.xmm[f"xmm{i}"][:8]) for i in range(8)]))
                self.w.block("what a call through a pointer writes is not known")
                self._leaves(POINTER_CALL, True, False)
                return (ins.next_ip,)
            t = x.a[0]
        if t is not None:
            name = self.v.import_at(t)
        if name in self.v.own:
            k, t, name = None, self._stand_in(name, self.m.sp - 8), None
            if t is None:
                return (ins.next_ip,)
        if name is not None:
            return "ended" if self._import(name, ins.ip) else (ins.next_ip,)
        sec = self.v.section_for(t)
        if sec is None or not sec.exec:
            raise Stop(f"the call at {ins.ip:#x} leaves the program's code")
        sp = sx.sub(self.regs["rsp"], C(8, 64))
        self.regs["rsp"] = sp
        self.wrote.append((ix.Register.RSP, "rsp"))
        self.store(sp, C(ins.next_ip, 64), ins.ip)
        off = sx.apart(sp, S("rsp0"))
        self.homes.update(range(off, off + 8) if off is not None else ())
        if self.entry and off is not None:
            self.frames = [f for f in self.frames if f[0] > off] + [(off, self.entry if t == self.own[0] else t)]
        if k in sx._BRANCH:
            return None
        self.m.push(ins.next_ip)
        return (t,)

    def jump(self, ins):
        k = ins.op_kind(0)
        if k in sx._BRANCH:
            t = ins.near_branch_target
            return (t,) if t in self.v.externs else None
        if k == ix.OpKind.MEMORY and ins.is_ip_rel_memory_operand and ins.ip_rel_memory_address in self.v.got:
            name = self.v.got[ins.ip_rel_memory_address]
            if name in self.v.own:
                t = self._stand_in(name, self.m.sp)
                return (self._ret(0) if t is None else t,)
            if self._import(name, ins.ip):
                return "ended"
            return (self._ret(0),)
        x = self._plain(self.get(ins, 0, 64), ins.ip)
        if x.op != "c":
            raise Stop(f"the jump at {ins.ip:#x} goes through a pointer")
        sec = self.v.section_for(x.a[0])
        if sec is None or not sec.exec:
            raise Stop(f"the jump at {ins.ip:#x} leaves the program's code")
        return (x.a[0],)

    def ret(self, ins):
        t = Half.join(self._parts(self.regs["rsp"], 8, ins.ip, True))
        if t.op != "c":
            raise Stop(f"the return at {ins.ip:#x} goes to an address the code wrote")
        self.regs["rsp"] = sx.add(self.regs["rsp"], C(8 + (ins.immediate(0) if ins.op_count else 0), 64))
        self.wrote.append((ix.Register.RSP, "rsp"))
        if self.m.sp >= self.stood[1]:
            self.stood, self.copying = (self.stood[0], 0, ""), None  # back from the stand-in
        return None


def show(name: str) -> str:
    """A symbol as a reader knows it: rdi0 is the first argument's register at entry."""
    if name.startswith("&"):
        return name[1:]
    if name.endswith("0") and name[:-1] in SYSV:
        return f"argument {SYSV.index(name[:-1]) + 1}"
    if name.startswith("got") and ":" in name:
        return f"how many bytes {name.split(':', 1)[1]} wrote"
    if name.startswith("ret") and ":" in name:
        return f"what {name.split(':', 1)[1]} returned"
    if name.startswith("out") and name.endswith(":set errno"):
        return f"whether call {name[3:].split(':')[0]} sets errno"
    if name.startswith("out") and ":" in name:
        call, off = name.split(":", 1)[1].rsplit("+", 1)
        if call == "errno":
            return f"errno after call {name[3:].split(':')[0]}"
        return f"the 8 bytes {call} put{'' if off == '0x0' else f' {off} bytes'} into its buffer"
    if name.startswith("[") and "]" in name:
        inner, size = name[1:].rsplit("]", 1)
        if inner.startswith("0x"):
            return f"the {size} bytes at {inner}"
        cut = max(inner.rfind("+"), inner.rfind("-"))
        off = inner[cut:]
        return f"the {size} byte{'s' if size != '1' else ''} at {show(inner[:cut])}{'' if off == '+0x0' else off}"
    return name
