"""More computed notes for the writer and judge, opt-in with `maid run --facts more` (docs/ACCURACY.md).

A reading of the 226 graded-false claims of two blind real-tool runs (2026-12-25) found four kinds a
lookup or a scan settles, the same way glosses.py settles the stack canary:

- a C-library constant misread: errno 4 called EAGAIN, fd 2 called stdout, signal 20 said to end the
  process, a file-type mask or a character-class bit named wrongly, 0x27 read as the digit 9;
- a call fact invented: arguments passed to a function that reads none, a wrapper that always exits
  said to return 0, a function that ends in a jump to another said to make no calls, a function whose
  address is only stored said to be called;
- a loop described where no instruction can run twice;
- a fixed address misread: a counter called a pointer, a variable called a constant.

Every note states what the bytes show, or what the C library defines, never what the program means.
A note that needs something this module cannot see (that a value is a file mode) says "if".
"""

from __future__ import annotations

import bisect
import re
import struct
from dataclasses import dataclass, field

import iced_x86 as ix

from . import glosses
from .inventory import function_starting, inventory

# ---------------------------------------------------------------- C-library tables (Linux, x86)
ERRNO = {1: "EPERM, not permitted", 2: "ENOENT, no such file", 3: "ESRCH, no such process",
         4: "EINTR, interrupted by a signal: usually retried", 5: "EIO, input/output error", 9: "EBADF, bad file descriptor",
         10: "ECHILD, no child process", 11: "EAGAIN, try again: nothing ready yet", 12: "ENOMEM, out of memory",
         13: "EACCES, permission denied", 17: "EEXIST, already exists", 20: "ENOTDIR, not a directory",
         21: "EISDIR, is a directory", 22: "EINVAL, invalid argument", 24: "EMFILE, too many open files",
         28: "ENOSPC, no space left", 29: "ESPIPE, not seekable", 32: "EPIPE, broken pipe", 34: "ERANGE, out of range",
         36: "ENAMETOOLONG", 39: "ENOTEMPTY, directory not empty", 104: "ECONNRESET", 110: "ETIMEDOUT",
         111: "ECONNREFUSED", 115: "EINPROGRESS"}
SIGNALS = {1: "SIGHUP", 2: "SIGINT, the interrupt key", 3: "SIGQUIT", 6: "SIGABRT", 9: "SIGKILL, ends the process",
           10: "SIGUSR1", 11: "SIGSEGV", 12: "SIGUSR2", 13: "SIGPIPE", 14: "SIGALRM, a timer", 15: "SIGTERM, asks the process to end",
           17: "SIGCHLD, a child changed state", 18: "SIGCONT, resumes a stopped process", 19: "SIGSTOP, suspends the process",
           20: "SIGTSTP, suspends the process until SIGCONT; it does not end it", 21: "SIGTTIN", 22: "SIGTTOU",
           28: "SIGWINCH, the terminal was resized"}
FDS = {0: "standard input", 1: "standard output", 2: "standard error"}
FCNTL = {0: "F_DUPFD", 1: "F_GETFD", 2: "F_SETFD", 3: "F_GETFL, reads the open flags", 4: "F_SETFL, sets the open flags"}
WHENCE = {0: "SEEK_SET, from the start", 1: "SEEK_CUR, from the current position", 2: "SEEK_END, from the end"}
HANDLER = {0: "SIG_DFL, the default action", 1: "SIG_IGN, ignore the signal"}
FAMILY = {1: "AF_UNIX", 2: "AF_INET", 10: "AF_INET6", 16: "AF_NETLINK", 17: "AF_PACKET"}
FILE_TYPE = {0x1000: "S_IFIFO, a pipe", 0x2000: "S_IFCHR, a character device", 0x4000: "S_IFDIR, a directory",
             0x6000: "S_IFBLK, a block device", 0x8000: "S_IFREG, a regular file", 0xA000: "S_IFLNK, a symbolic link",
             0xC000: "S_IFSOCK, a socket"}
# glibc's <ctype.h> table of 16-bit masks, as an x86 program reads them
CTYPE = {0x100: "isupper", 0x200: "islower", 0x400: "isalpha", 0x800: "isdigit", 0x1000: "isxdigit",
         0x2000: "isspace (whitespace)", 0x4000: "isprint", 0x8000: "isgraph", 0x1: "isblank", 0x2: "iscntrl",
         0x4: "ispunct", 0x8: "isalnum"}
_OPEN_BITS = {0x40: "O_CREAT", 0x80: "O_EXCL", 0x100: "O_NOCTTY", 0x200: "O_TRUNC", 0x400: "O_APPEND",
              0x800: "O_NONBLOCK", 0x10000: "O_DIRECTORY", 0x20000: "O_NOFOLLOW", 0x80000: "O_CLOEXEC"}


def open_flags(v: int) -> str | None:
    if v < 0 or v > 0xFFFFFF or v & 3 == 3:
        return None
    parts = [("O_RDONLY", "O_WRONLY", "O_RDWR")[v & 3]]
    rest = v & ~3
    for bit, name in _OPEN_BITS.items():
        if rest & bit:
            parts.append(name)
            rest &= ~bit
    if rest:
        parts.append(f"{rest:#x}")
    return " | ".join(parts)


# call -> {argument index (0-based): (what the argument is, table or function)}
CONST_ARGS: dict[str, dict[int, tuple[str, object]]] = {
    "kill": {1: ("signal", SIGNALS)}, "raise": {0: ("signal", SIGNALS)}, "killpg": {1: ("signal", SIGNALS)},
    "signal": {0: ("signal", SIGNALS), 1: ("handler", HANDLER)}, "sigaction": {0: ("signal", SIGNALS)},
    "write": {0: ("fd", FDS)}, "read": {0: ("fd", FDS)}, "isatty": {0: ("fd", FDS)}, "close": {0: ("fd", FDS)},
    "dup2": {0: ("fd", FDS), 1: ("fd", FDS)}, "fsync": {0: ("fd", FDS)}, "tcsetattr": {0: ("fd", FDS)},
    "tcgetattr": {0: ("fd", FDS)}, "fcntl": {0: ("fd", FDS), 1: ("command", FCNTL)},
    "lseek": {2: ("whence", WHENCE)}, "fseek": {2: ("whence", WHENCE)}, "fseeko": {2: ("whence", WHENCE)},
    "open": {1: ("flags", open_flags)}, "open64": {1: ("flags", open_flags)}, "openat": {2: ("flags", open_flags)},
    "socket": {0: ("family", FAMILY)},
}

# What more C-library calls do. Kept apart from glosses.IMPORTS so the default notes do not change.
MORE_IMPORTS: dict[str, str] = {
    "__uflow": "stdio's refill: reads the next byte of the stream and returns it (the slow path of getc): __uflow(stream)",
    "__overflow": "stdio's flush: writes one byte to the stream (the slow path of putc): __overflow(stream, c)",
    "__fdelt_chk": "a bounds check on a file descriptor number before FD_SET/FD_ISSET (aborts if it is 1024 or more); "
                   "returns the index of its word in the fd_set. It closes or deletes nothing: __fdelt_chk(fd)",
    "__read_chk": "read() with a check that n fits the buffer: reads up to n bytes from fd into buf: __read_chk(fd, buf, n, buf_size)",
    "__memcpy_chk": "memcpy with a check that n fits the destination: __memcpy_chk(dst, src, n, dst_size)",
    "__memmove_chk": "memmove with a check that n fits the destination: __memmove_chk(dst, src, n, dst_size)",
    "__memset_chk": "memset with a check that n fits the destination: __memset_chk(dst, byte, n, dst_size)",
    "__strcpy_chk": "strcpy with a check of the destination's size: __strcpy_chk(dst, src, dst_size)",
    "__strncpy_chk": "strncpy with a check of the destination's size: __strncpy_chk(dst, src, n, dst_size)",
    "__strcat_chk": "strcat with a check of the destination's size: __strcat_chk(dst, src, dst_size)",
    "__printf_chk": "printf; the first argument is a compiler flag, the format is the second: __printf_chk(flag, format, ...)",
    "__fprintf_chk": "fprintf; the second argument is a compiler flag, the format is the third: __fprintf_chk(stream, flag, format, ...)",
    "__sprintf_chk": "sprintf into dst: __sprintf_chk(dst, flag, dst_size, format, ...)",
    "__snprintf_chk": "snprintf into dst, at most n bytes: __snprintf_chk(dst, n, flag, dst_size, format, ...)",
    "__vfprintf_chk": "vfprintf: __vfprintf_chk(stream, flag, format, va_list)",
    "__errno_location": "returns the address of errno, the last error code; it reports nothing itself",
    "__ctype_b_loc": "returns the address of a pointer to the character-class table (isalpha, isspace, ...), indexed by character",
    "__ctype_tolower_loc": "returns the address of a pointer to the lower-case conversion table, indexed by character",
    "__ctype_toupper_loc": "returns the address of a pointer to the upper-case conversion table, indexed by character",
    "__cxa_atexit": "registers a function to run at exit; it does not call it now: __cxa_atexit(function, argument, dso_handle)",
    "atexit": "registers a function to run at exit; it does not call it now: atexit(function)",
    "signal": "installs a handler for a signal; it does not call it now: signal(signal_number, handler)",
    "sigaction": "installs or reads a signal's handler; it does not call it now: sigaction(signal_number, new*, old*)",
    "kill": "sends a signal to a process; what happens depends on the signal: kill(pid, signal_number)",
    "qsort": "sorts an array, calling compare as needed: qsort(base, count, size, compare)",
    "bsearch": "binary search of a sorted array: bsearch(key, base, count, size, compare)",
    "strcspn": "length of the start of s that has none of the characters in reject: strcspn(s, reject)",
    "strspn": "length of the start of s made only of the characters in accept: strspn(s, accept)",
    "strrchr": "finds the last occurrence of a character; returns a pointer to it or NULL: strrchr(s, c)",
    "strchr": "finds the first occurrence of a character; returns a pointer to it or NULL: strchr(s, c)",
    "strstr": "finds the first occurrence of needle in haystack; returns a pointer or NULL: strstr(haystack, needle)",
    "strpbrk": "finds the first character of s that is in accept; returns a pointer or NULL: strpbrk(s, accept)",
    "memchr": "finds the first byte c in the first n bytes; returns a pointer or NULL: memchr(s, c, n)",
    "strcmp": "compares two strings; returns 0 when they are equal: strcmp(a, b)",
    "strncmp": "compares at most n characters; returns 0 when they are equal: strncmp(a, b, n)",
    "strcasecmp": "compares two strings ignoring case; returns 0 when they are equal: strcasecmp(a, b)",
    "strncasecmp": "compares at most n characters ignoring case; returns 0 when equal: strncasecmp(a, b, n)",
    "memcmp": "compares n bytes; returns 0 when they are equal: memcmp(a, b, n)",
    "strtol": "converts text to a long; stores where it stopped in *end: strtol(text, end*, base)",
    "strtoul": "converts text to an unsigned long; stores where it stopped in *end: strtoul(text, end*, base)",
    "putc": "writes one character to a stream; the character is the first argument: putc(c, stream)",
    "fputc": "writes one character to a stream; the character is the first argument: fputc(c, stream)",
    "_IO_putc": "writes one character to a stream; the character is the first argument: _IO_putc(c, stream)",
    "fputs": "writes a string to a stream; the stream is the second argument: fputs(s, stream)",
    "getc": "reads one character from a stream; returns it, or -1 at end of file: getc(stream)",
    "fgetc": "reads one character from a stream; returns it, or -1 at end of file: fgetc(stream)",
    "_IO_getc": "reads one character from a stream; returns it, or -1 at end of file: _IO_getc(stream)",
    "rename": "renames a file; the old name is the first argument: rename(old_path, new_path)",
    "unlink": "deletes a file name: unlink(path)",
    "stat": "reads a file's metadata into *buf, following links; returns 0 on success, -1 on failure: stat(path, buf*)",
    "lstat": "reads a file's metadata into *buf without following a final link; returns 0 on success: lstat(path, buf*)",
    "fstat": "reads an open file's metadata into *buf; returns 0 on success: fstat(fd, buf*)",
    "realloc": "resizes an allocation; returns the block's new address (it may move), or NULL: realloc(ptr, new_size)",
    "calloc": "allocates count * size bytes, zeroed: calloc(count, size)",
    "fork": "creates a child process; returns 0 in the child, the child's pid in the parent, -1 on failure",
    "waitpid": "waits for a child process to change state: waitpid(pid, status*, options)",
    "dup2": "makes new_fd refer to the same file as old_fd: dup2(old_fd, new_fd)",
    "pipe": "creates a pipe; fds[0] is the read end, fds[1] the write end: pipe(fds*)",
    "semop": "performs the semaphore operations in ops: each one's sem_op field says whether it takes (negative) or "
             "releases (positive); the call alone does not say which: semop(id, ops*, count)",
    "getenv": "returns the value of an environment variable, or NULL when it is not set: getenv(name)",
    "dcgettext": "returns the translation of a message (the message itself when there is none); it prints nothing: "
                 "dcgettext(domain, message, category)",
    "gettext": "returns the translation of a message; it prints nothing: gettext(message)",
    "getopt": "returns the next option letter from argv, or -1 when the options are done: getopt(argc, argv, optstring)",
    "getopt_long": "returns the next option from argv, or -1 when the options are done: "
                   "getopt_long(argc, argv, optstring, longopts, index*)",
    "fcntl": "reads or changes a property of an open file descriptor, by command: fcntl(fd, command, ...)",
    "isatty": "returns 1 when the file descriptor is a terminal: isatty(fd)",
    "strlen": "returns the length of a string: strlen(s)",
    "strcpy": "copies a string; the destination is the first argument: strcpy(dst, src)",
    "strncpy": "copies at most n characters; the destination is the first argument: strncpy(dst, src, n)",
    "strcat": "appends src to the string in dst: strcat(dst, src)",
    "memcpy": "copies n bytes; the destination is the first argument: memcpy(dst, src, n)",
    "memmove": "copies n bytes (the ranges may overlap); the destination is the first argument: memmove(dst, src, n)",
    "memset": "fills n bytes with one byte value: memset(dst, byte, n)",
    "fwrite": "writes count items of size bytes to a stream; the stream is the last argument: fwrite(buf, size, count, stream)",
    "fopen": "opens a file as a stream; returns NULL on failure: fopen(path, mode)",
    "fclose": "closes a stream: fclose(stream)",
    "gettimeofday": "stores the current time in *tv: gettimeofday(tv*, tz*)",
    "select": "waits until a file descriptor in the sets is ready: select(nfds, read*, write*, except*, timeout*)",
    "sscanf": "parses the text s by a format into the pointers that follow: sscanf(s, format, ...)",
}

_SUFFIX = re.compile(r"@(?:plt|got|iat|stub|reloc)$")


def import_note(name: str) -> str | None:
    """A note for an import glosses.IMPORTS does not cover. Only for a name the loader resolved."""
    if not _SUFFIX.search(name):
        return None
    bare = _SUFFIX.sub("", name)
    if bare in glosses.IMPORTS or bare.lstrip("_") in glosses.IMPORTS:
        return None
    text = MORE_IMPORTS.get(bare)
    return f"{{{text}}}" if text else None


_EXIT_ARITY = {"abort": 0, "__stack_chk_fail": 0, "__fortify_fail": 1, "exit": 1, "_exit": 1, "_Exit": 1,
               "quick_exit": 1, "pthread_exit": 1, "__assert_fail": 4, "longjmp": 2, "__cxa_throw": 3}


def import_arity(name: str) -> int | None:
    """How many arguments an import takes, from glosses or the signatures above; None for any number."""
    n = glosses.arity(name)
    if n is not None:
        return n
    bare = _SUFFIX.sub("", name)
    if bare in _EXIT_ARITY:
        return _EXIT_ARITY[bare]
    m = re.search(rf"\b{re.escape(bare)}\(([^()]*)\)", MORE_IMPORTS.get(bare, ""))
    if not m or "..." in m[1]:
        return {"fork": 0, "__errno_location": 0, "__ctype_b_loc": 0, "__ctype_tolower_loc": 0,
                "__ctype_toupper_loc": 0, "getpid": 0, "getuid": 0, "geteuid": 0, "getppid": 0}.get(bare)
    return len([a for a in m[1].split(",") if a.strip()])


# ---------------------------------------------------------------- registers
_ARG = (ix.Register.RDI, ix.Register.RSI, ix.Register.RDX, ix.Register.RCX, ix.Register.R8, ix.Register.R9)
_ARG_NAMES = ("rdi", "rsi", "rdx", "rcx", "r8", "r9")
_SAVED = {"rbx", "rbp", "r12", "r13", "r14", "r15"}
_READS = {ix.OpAccess.READ, ix.OpAccess.READ_WRITE, ix.OpAccess.COND_READ, ix.OpAccess.READ_COND_WRITE}
_WRITES = {ix.OpAccess.WRITE, ix.OpAccess.READ_WRITE}
_ANY_WRITE = {ix.OpAccess.WRITE, ix.OpAccess.READ_WRITE, ix.OpAccess.COND_WRITE, ix.OpAccess.READ_COND_WRITE}
_REG = r"(?:r\d+[dwb]?|[re]?[abcd]x|[abcd][lh]|[re]?[sd]il?|[re]?[sb]pl?)"
_BYTE_REG = re.compile(r"^(?:[abcd][lh]|[sd]il|[sb]pl|r\d+b)$")


def fam(reg: str) -> str:
    """The 64-bit register a name is part of: eax -> rax, r8d -> r8, dil -> rdi."""
    m = re.fullmatch(r"r(\d+)[dwb]?", reg)
    if m:
        return f"r{m[1]}"
    core = reg.lstrip("re")
    if core in ("ax", "al", "ah"):
        return "rax"
    if core in ("bx", "bl", "bh"):
        return "rbx"
    if core in ("cx", "cl", "ch"):
        return "rcx"
    if core in ("dx", "dl", "dh"):
        return "rdx"
    return "r" + core.rstrip("l") if core.rstrip("l") in ("si", "di", "sp", "bp") else reg


def _dest(text: str) -> str | None:
    """The register an instruction writes as its first operand, as a family; None for a store or a compare."""
    m = re.match(rf"^(\w+) ({_REG})(?:,|$)", text)
    if not m or m[1] in ("cmp", "test", "push", "bt"):
        return None
    return fam(m[2])


_SETS = re.compile(rf"^(?:or {_REG}, 0xf{{8}}(?:f{{8}})?|and {_REG}, 0|sbb ({_REG}), \1)$")


_HIGH = (ix.Register.AH, ix.Register.BH, ix.Register.CH, ix.Register.DH)


def _usage(b, ins, partial: bool = False) -> tuple[dict[int, int], dict[int, int]]:
    """(argument registers read, argument registers written) by one instruction: index into _ARG -> how
    many of the register's low bytes (1, 2, 4 or 8; a 4-byte write clears the rest, so it is the whole).
    partial: also count a write that may not happen (cmov), for "what may this code change"."""
    raw = b.read(ins.addr, ins.length)
    dec = ix.Decoder(64, raw, ip=ins.addr)
    reads: dict[int, int] = {}
    writes: dict[int, int] = {}
    sets = _SETS.match(ins.text)  # `or edx, 0xffffffff`, `sbb eax, eax`: the old value does not matter
    for u in ix.InstructionInfoFactory().info(dec.decode()).used_registers():
        full = ix.RegisterExt.full_register(u.register)
        if full not in _ARG:
            continue
        k = _ARG.index(full)
        high = u.register in _HIGH  # ch, dh: the second byte alone
        size = 2 if high else ix.RegisterExt.size(u.register)
        if u.access in _READS and ins.mnemonic != "cpuid" and not sets:  # cpuid reads ecx as a sub-leaf, set or not
            reads[k] = max(reads.get(k, 0), size)
        if u.access in (_ANY_WRITE if partial else _WRITES) and (partial or not high):
            writes[k] = max(writes.get(k, 0), size)
    return reads, writes


_PROLOGUE = re.compile(rf"^(?:endbr64|push {_REG}|mov {_REG}, {_REG}|sub rsp, \S+)$")


def _unclear_pushes(code: dict[int, object]) -> set[int]:
    """Addresses of opening pushes of an argument register that the function never pops back: `push rcx`
    among the saves. Size-optimised code does this only to align the stack, where other code writes
    `sub rsp, 8`, and it reads no argument then. But `push rdi` is also how a seventh argument is passed
    on to a call, with `pop rdx` to drop it afterwards, and the two look the same from here: the count of a
    function that does it with a register it has not written is not stated."""
    popped = {i.text.split()[1] for i in code.values() if i.mnemonic == "pop" and " " in i.text}
    out: set[int] = set()
    for a in sorted(code):
        ins = code[a]
        if not _PROLOGUE.match(ins.text):
            break
        if ins.mnemonic == "push" and ins.text.split()[1] in _ARG_NAMES and ins.text.split()[1] not in popped:
            out.add(a)
    return out


# ---------------------------------------------------------------- whole-program facts
@dataclass
class Program:
    noreturn: set[int] = field(default_factory=set)  # starts of functions that never return
    arity: dict[int, int | None] = field(default_factory=dict)
    clobber: dict[int, int] = field(default_factory=dict)  # function start -> argument registers it may write (bits)
    globals: dict[int, str] = field(default_factory=dict)  # address -> note text
    code: dict[int, dict[int, object]] = field(default_factory=dict)  # function start -> {addr: Insn}


MAX_FUNCS = 20000
MAX_STEPS = 4000


def _insns(b, p: Program, f) -> dict[int, object]:
    if f.lo not in p.code:
        try:
            p.code[f.lo] = {i.addr: i for i in b.decode(f.lo, f.hi)}
        except Exception:  # noqa: BLE001 - undecodable bytes: no facts about this function
            p.code[f.lo] = {}
    return p.code[f.lo]


def _stub(b, f) -> bool:
    """A PLT or import stub, not code of the program."""
    sec = b.section_for(f.lo)
    return sec is None or b.is_stub_section(sec)


def _bare(name: str | None) -> str:
    return _SUFFIX.sub("", name or "").split("@")[0]


def _exits(name: str | None) -> bool:
    from .cfg import NORETURN
    n = _bare(name)
    return bool(n) and n.lstrip("_") in {x.lstrip("_") for x in NORETURN}


def _returns(b, p: Program, f, name) -> bool:
    """True when some path from f's entry may come back to the caller. Anything this scan cannot follow
    (an indirect jump, a jump out of the function, running off its end) counts as returning."""
    code = _insns(b, p, f)
    if not code:
        return True
    seen, work = set(), [f.lo]
    while work:
        a = work.pop()
        if a in seen:
            continue
        seen.add(a)
        ins = code.get(a)
        if ins is None or ins.flow in ("ret", "ijump", "invalid") or len(seen) > MAX_STEPS:
            return True
        if ins.flow == "call":
            if ins.target is not None and (ins.target in p.noreturn or _exits(name(ins.target))):
                continue
        elif ins.flow == "icall":
            from . import callees
            c = callees.at(b, ins.addr)
            if c is not None and _exits(c.name):
                continue
        elif ins.flow in ("jump", "cjump"):
            t = ins.target
            if t is None:
                return True
            if f.lo <= t < f.hi:
                work.append(t)
            elif not (t in p.noreturn or _exits(name(t))):
                return True
            if ins.flow == "jump":
                continue
        work.append(ins.end)
    return False


_OPTIONAL = {"open", "open64", "openat", "openat64"}  # the mode argument is read only when the file is created


def _open_arity(code: dict[int, object], ins, bare: str) -> int | None:
    """How many arguments this call or tail jump to open or openat reads: the mode too when the flags, a
    constant set just before it, create a file. None when the flags are not a constant here (a wrapper that
    passes its own flags and mode on reads the mode whenever its caller asks for a new file)."""
    import dataclasses
    seq = [code[a] for a in sorted(code) if a < ins.addr] + [dataclasses.replace(ins, flow="call")]
    at = 2 if bare.startswith("openat") else 1  # which argument holds the flags
    for m in _CALL_ARG.finditer(glosses.call_args(seq, len(seq) - 1) or ""):
        if int(m[1]) - 1 == at:
            v = int(m[2], 0)
            return at + (2 if v & 0x40 or v & 0x410000 == 0x410000 else 1)  # O_CREAT, O_TMPFILE
    return None


def _clobbers(b, p: Program, f, depth: int = 0) -> int:
    """Which argument registers a call to this function may change, as bits of _ARG: those its own code
    writes and those its callees may. A compiler that sees a local callee knows this too, and keeps a
    caller's argument in rdi across a call that leaves rdi alone (GCC's -fipa-ra), so "a call changes every
    argument register" is wrong for calls inside the program. Anything not followed counts as all six."""
    if f.lo in p.clobber:
        return p.clobber[f.lo]
    if depth > 6:
        return 0x3F
    p.clobber[f.lo] = 0x3F  # a cycle: all
    mask = 0
    for ins in _insns(b, p, f).values() or [None]:
        if ins is None or ins.flow in ("icall", "ijump", "invalid"):
            mask = 0x3F
        elif ins.flow == "call" or ins.flow in ("jump", "cjump") and ins.target is not None and not f.lo <= ins.target < f.hi:
            g = function_starting(b, ins.target) if ins.target is not None else None
            mask |= _clobbers(b, p, g, depth + 1) if g is not None and not _stub(b, g) else 0x3F
        else:
            try:
                for k in _usage(b, ins, partial=True)[1]:
                    mask |= 1 << k
            except Exception:  # noqa: BLE001
                mask = 0x3F
        if mask == 0x3F:
            break
    p.clobber[f.lo] = mask
    return mask


def _arity(b, p: Program, f, name, depth: int = 0) -> int | None:
    """How many of rdi, rsi, rdx, rcx, r8, r9 the function reads before writing them, on any path, counting
    what it passes on untouched to a call whose own count is known. None when a path cannot be followed."""
    if f.lo in p.arity:
        return p.arity[f.lo]
    if depth > 6:
        return None
    p.arity[f.lo] = None  # a cycle: unknown
    code = _insns(b, p, f)
    used: set[int] = set()
    # Registers read whole after only their low byte or word was written: `sete dl; or eax, edx` reads no
    # argument (upper bits the code then ignores), `xor dil, dil; or rdi, 1` reads most of one. Not told
    # apart, so the count is not stated when such a register would raise it.
    maybe: set[int] = set()
    unclear = _unclear_pushes(code)
    seen, work, steps = set(), [(f.lo, 0, 0)], 0
    ok = bool(code)
    while work and ok:
        a, written, narrow = work.pop()  # written: whole registers, a bit each; narrow: low bytes written, 2 bits each
        if (a, written, narrow) in seen:
            continue
        seen.add((a, written, narrow))
        steps += 1
        ins = code.get(a)
        if ins is None or ins.flow in ("ijump", "invalid") or steps > MAX_STEPS:
            ok = False
            break
        if written == 0x3F or ins.flow == "ret":
            continue
        free = [k for k in range(6) if not written >> k & 1 and not narrow >> 2 * k & 3]

        def passed(target, nm) -> bool:
            """Counts what a callee reads of the registers still untouched; False when that is unknown."""
            g = function_starting(b, target) if target is not None else None
            n = None
            if g is not None and not _stub(b, g) and g.lo != f.lo:
                n = _arity(b, p, g, name, depth + 1)
            elif nm and _SUFFIX.search(nm):
                n = _open_arity(code, ins, _bare(nm)) if _bare(nm) in _OPTIONAL else import_arity(nm)
            if n is None:
                return False
            used.update(k for k in free if k < n)
            return True

        if ins.flow in ("call", "icall"):
            nm = name(ins.target) if ins.target is not None else None
            if ins.flow == "icall":
                from . import callees
                c = callees.at(b, ins.addr)
                nm = (c.name + b.slot_suffix) if c is not None else None
            if not passed(ins.target, nm):
                ok = False
                break
            g = function_starting(b, ins.target) if ins.flow == "call" and ins.target is not None else None
            kept = g is not None and not _stub(b, g)  # a function of the program: only what it may write is lost
            work.append((ins.end, written | (_clobbers(b, p, g) if kept else 0x3F), narrow))
            continue
        if ins.flow == "jump" and ins.target is not None and not f.lo <= ins.target < f.hi:
            if not passed(ins.target, name(ins.target)):
                ok = False
            continue
        try:
            reads, writes = _usage(b, ins)
        except Exception:  # noqa: BLE001
            ok = False
            break
        if ins.text.startswith("test al, al") and not written and a < f.lo + 64:
            ok = False  # a variadic function's entry: it saves every register whatever it was passed
            break
        if a in unclear and any(k in free for k in reads):
            ok = False  # padding or a stack argument: not told apart
            break
        for k, size in reads.items():
            if written >> k & 1:
                continue
            had = narrow >> 2 * k & 3
            if not had:
                used.add(k)
            elif size > had:
                maybe.add(k)
        for k, size in writes.items():
            if size >= 4:
                written |= 1 << k
            else:
                narrow = narrow & ~(3 << 2 * k) | max(narrow >> 2 * k & 3, size) << 2 * k
        if ins.flow in ("jump", "cjump"):
            if ins.target is None:
                ok = False
                break
            if f.lo <= ins.target < f.hi:
                work.append((ins.target, written, narrow))
            else:
                ok = False  # a conditional jump out of the function: a split-off part
                break
            if ins.flow == "jump":
                continue
        work.append((ins.end, written, narrow))
    n = max(used) + 1 if used else 0
    p.arity[f.lo] = n if ok and not any(k >= n for k in maybe) else None
    return p.arity[f.lo]


_PTR = re.compile(r"(byte|word|dword|qword|xmmword|ymmword) ptr ")
_WIDTH = {"byte": 1, "word": 2, "dword": 4, "qword": 8, "xmmword": 16, "ymmword": 32}
_IN_PLACE = ("add", "sub", "inc", "dec")


def _reg_width(reg: str) -> int | None:
    reg = reg.strip()
    if re.fullmatch(r"r(?:\d+|[a-ds][xip]|[sb]p)", reg):
        return 8
    if re.fullmatch(r"e[a-ds][xip]|e[sb]p|r\d+d", reg):
        return 4
    if re.fullmatch(r"[a-ds][xip]|[sb]p|r\d+w", reg):
        return 2
    if _BYTE_REG.match(reg):
        return 1
    if reg.startswith("xmm"):
        return None  # movss reads 4, movsd 8: the mnemonic says, not the register
    return None


_SSE_WIDTH = {"movss": 4, "movsd": 8, "cvtss2sd": 4, "cvtsd2ss": 8, "addsd": 8, "subsd": 8, "mulsd": 8, "divsd": 8,
              "addss": 4, "subss": 4, "mulss": 4, "divss": 4, "comisd": 8, "ucomisd": 8, "comiss": 4, "ucomiss": 4,
              "movq": 8, "movd": 4, "pxor": 16, "movaps": 16, "movups": 16, "movdqa": 16, "movdqu": 16}


@dataclass
class _Glob:
    widths: set[int] = field(default_factory=set)
    writes: list[int] = field(default_factory=list)  # addresses of instructions that store to it
    consts: set[int] = field(default_factory=set)
    other_store: bool = False  # a store of something that is not a constant
    in_place: list[int] = field(default_factory=list)
    reads: int = 0
    deref: int | None = None  # where the loaded value is used as an address
    taken: bool = False  # its address goes somewhere (lea, an immediate): it may be written through a pointer
    indexed: bool = False  # used as the base of an array access


_FIELD = 0x40  # what lies this close after a taken address may be a field of the structure that starts there


def _stored_in_data(b, among: set[int]) -> set[int]:
    """Which of these addresses the image itself holds as a pointer (a relative relocation, or an aligned
    word of a data section): a static `int *alias = &flag;` takes the address as surely as a lea does."""
    from .binary import _META_SECTIONS
    out = among & b.reloc_targets
    if not among or struct.pack("=I", 1) != struct.pack("<I", 1):  # pragma: no cover - big-endian hosts
        return out
    for s in b.sections:
        if s.exec or s.nobits or s.name.startswith(_META_SECTIONS):
            continue
        buf = b.read(s.addr, s.size)
        out |= among.intersection(memoryview(buf[:len(buf) - len(buf) % 8]).cast("Q"))
    return out


def _stores(b, ins) -> bool:
    """Whether the instruction writes its memory operand. Asked of the decoder, not read off the operand
    order: `call [0x4000]`, `jmp [0x4000]` and `div dword ptr [0x4000]` name the address first and only read it."""
    try:
        dec = ix.Decoder(64 if b.bitness == 64 else 32, b.read(ins.addr, ins.length), ip=ins.addr)
        stack = (ix.Register.RSP, ix.Register.ESP, ix.Register.SP)  # a call or push also writes the stack
        return any(m.access in _ANY_WRITE and m.base not in stack
                   for m in ix.InstructionInfoFactory().info(dec.decode()).used_memory())
    except Exception:  # noqa: BLE001 - not decodable here: say nothing was stored
        return False


def _globals(b, name) -> dict[int, str]:
    """A note for each fixed data address the code reads or writes directly: how wide, who writes it, and
    whether what is loaded from it is used as an address. Only what the instructions show."""
    data = {s.name: s for s in b.sections if not s.exec and s.name in (".data", ".bss")}
    if not data or b.bitness != 64:
        return {}

    def sec(a: int):
        return next((s for s in data.values() if s.addr <= a < s.addr + s.size), None)
    g: dict[int, _Glob] = {}
    for insns in b.sweep().values():
        for k, ins in enumerate(insns):
            for r in ins.refs:
                if sec(r) is None:
                    continue
                st = g.setdefault(r, _Glob())
                exact = f"[{r:#x}]"
                if exact not in ins.text:
                    if f"{r:#x}" in ins.text and "[" in ins.text and ins.mnemonic != "lea":
                        st.indexed = True
                    else:
                        st.taken = True
                    continue
                mn, _, rest = ins.text.partition(" ")
                if mn == "lea":
                    st.taken = True
                    continue
                ops = [o.strip() for o in rest.split(", ")]
                first = exact in ops[0]
                m = _PTR.search(ops[0] if first else ops[-1])
                other = ops[-1] if first else ops[0]
                # `movsxd rax, [x]` reads four bytes, whatever the register: the disassembly leaves the size out
                w = _WIDTH[m[1]] if m else 4 if mn == "movsxd" and not first else (_SSE_WIDTH.get(mn) or _reg_width(other))
                if w:
                    st.widths.add(w)
                if _stores(b, ins):
                    st.writes.append(ins.addr)
                    if mn in _IN_PLACE:
                        st.in_place.append(ins.addr)
                    elif mn == "mov" and len(ops) == 2 and re.fullmatch(r"-?(?:0x[0-9a-f]+|\d+)", ops[1]):
                        st.consts.add(int(ops[1], 0))
                    else:
                        st.other_store = True
                    continue
                st.reads += 1
                if mn == "mov" and not first and w == 8 and st.deref is None:
                    reg = fam(ops[0])
                    for nxt in insns[k + 1:k + 9]:
                        # as the base of an access: [rax], [rax+8], [rax+rcx*4]; not as an index, [rax*8+0x4000]
                        if re.search(rf"\[{reg}(?:[+\-\]])", nxt.text.replace(" ", "")) and nxt.mnemonic != "lea":
                            st.deref = nxt.addr
                            break
                        if nxt.flow not in ("other", "cjump") or _dest(nxt.text) == reg:
                            break
    for a in _stored_in_data(b, set(g)):  # `int *alias = &flag;`: the image holds the address
        g[a].taken = True
    known = sorted(a for a, st in g.items() if st.taken)  # addresses that go somewhere as pointers
    # Accesses of different addresses that overlap (a qword at x, a byte at x+1) are one object seen two
    # ways: nothing is said of either.
    spans = sorted((a, max(st.widths, default=1)) for a, st in g.items())
    overlap: set[int] = set()
    for i, (a, w) in enumerate(spans):
        for a2, _ in spans[i + 1:]:
            if a2 >= a + w:
                break
            overlap |= {a, a2}
    out = {}
    for a, st in g.items():
        if st.indexed or a in overlap or len(st.widths) != 1 or not (st.reads or st.writes):
            continue
        w = next(iter(st.widths))
        # An address that is also taken (lea, or kept in data) may be the start of an array or be written
        # through the pointer: its width and the values stored are then not known from the direct accesses.
        # The same holds for what lies just after a taken address: a field of a structure passed by pointer.
        k = bisect.bisect_right(known, a)
        reachable = st.taken or (k > 0 and a - known[k - 1] <= _FIELD)
        only = (sorted(st.consts) if st.writes and st.consts and not st.other_store and not st.in_place
                and not reachable and len(st.consts) <= 4 else None)
        parts = []
        if st.deref is not None:
            parts.append(f"holds a pointer, used as an address at {st.deref:#x}")
        elif w < 8 and not st.taken:
            parts.append(f"{w}-byte value, not a pointer")
        if st.in_place:
            parts.append(f"changed in place at {st.in_place[0]:#x}")
        if only:
            top = 1 << (8 * w) if w <= 8 else 0  # 0xffffffff in a 4-byte variable is also -1: show both
            parts.append("its stores write only " + ", ".join(f"{c:#x} ({c - top})" if top and c >= top >> 1 else str(c) for c in only))
        elif not st.writes and not st.taken:
            if sec(a).name == ".data":
                raw = b.read(a, w) if w <= 8 else b""
                init = f" {int.from_bytes(raw, 'little'):#x}" if len(raw) == w else ""
                parts.append(f"never stored to directly: initial value{init}")
        elif st.writes and w >= 8 and st.deref is None:
            parts.append(f"a variable, not a constant: stored to at {st.writes[0]:#x}")
        if not parts:
            continue
        out[a] = "{" + "; ".join(parts) + "}"
    return out


def program(b, name) -> Program:
    """Facts that need every function: computed once for a binary and kept on it."""
    cached = getattr(b, "_morefacts", None)
    if cached is not None:
        return cached
    p = Program()
    funcs = [f for f in inventory(b) if f.kind == "func" and not _stub(b, f)]
    if b.bitness == 64 and len(funcs) <= MAX_FUNCS:
        for _ in range(6):  # a wrapper of a wrapper of exit: until nothing changes
            new = {f.lo for f in funcs if f.lo not in p.noreturn and not _returns(b, p, f, name)}
            if not new:
                break
            p.noreturn |= new
        try:
            p.globals = _globals(b, name)
        except Exception:  # noqa: BLE001 - optional notes
            p.globals = {}
    b._morefacts = p
    return p


def arity(b, f, name) -> int | None:
    if b.bitness != 64 or not b.format.startswith("ELF"):
        return None  # System V argument registers only
    try:
        return _arity(b, program(b, name), f, name)
    except RecursionError:
        return None


def reads(b, ins, name) -> int | None:
    """How many argument registers the function called at ins reads, when that is known: a function of the
    program by its own code (arity), an import by its fixed signature. None when it is not known, and a
    caller then lists every register it sets. Three graded-false claims of the repeat run (2026-12-25) passed
    "the first argument (rdi)" to a function that takes none: the register was set for something later."""
    if b.bitness != 64 or not b.format.startswith("ELF"):
        return None
    if ins.flow == "call" and ins.target is not None:
        g = function_starting(b, ins.target)
        if g is not None and not _stub(b, g):
            return arity(b, g, name)
    callee = _callee(b, ins, name)
    if not callee or not _SUFFIX.search(callee) or _bare(callee) in _OPTIONAL:
        return None
    return import_arity(callee)


# ---------------------------------------------------------------- loops
@dataclass
class Loops:
    back: list[tuple[int, int]] = field(default_factory=list)  # (jump address, target): target <= jump
    rep: list[int] = field(default_factory=list)  # rep-prefixed string instructions, the loop instruction
    recursive: bool = False
    unsure: bool = False  # an indirect jump or a jump into another function's body: a loop cannot be ruled out

    @property
    def none(self) -> bool:
        return not (self.back or self.rep or self.recursive or self.unsure)

    def spans(self) -> list[tuple[int, int]]:
        return [(t, a) for a, t in self.back] + [(a, a) for a in self.rep]


def _comes_back(code: dict[int, object], jump: int, target: int, stops: set[int]) -> bool:
    """Whether control can get from the target of a backward jump to that jump again inside the function.
    A jump back to code shared by several paths (a common exit laid out earlier) does not: it is no loop."""
    seen, work = set(), [target]
    while work:
        a = work.pop()
        if a in seen:
            continue
        seen.add(a)
        if a == jump:
            return True
        ins = code.get(a)
        if ins is None or ins.flow in ("ret", "ijump", "invalid") or a in stops:
            continue
        if ins.flow in ("jump", "cjump") and ins.target is not None:
            work.append(ins.target)
        if ins.flow != "jump":
            work.append(ins.end)
    return False


def loops(b, f, insns=None) -> Loops:
    """Where the function's own code can run an instruction twice in one call. A cycle of jumps laid out
    in one address range must hold a jump to a lower or equal address that control can reach again from
    its target, so a function without one, without a repeat instruction, a call to itself or a jump this
    scan cannot follow, has no loop of its own. (Two functions that call each other still repeat.)"""
    out = Loops()
    try:
        insns = insns if insns is not None else b.decode(f.lo, f.hi)
    except Exception:  # noqa: BLE001
        out.unsure = True
        return out
    code = {i.addr: i for i in insns}
    p = getattr(b, "_morefacts", None)
    stops = {i.addr for i in insns if i.flow == "call" and i.target is not None
             and (_exits(b.name_of(i.target)) or p is not None and i.target in p.noreturn)}
    back = []
    for ins in insns:
        if ins.flow in ("ijump", "invalid"):
            out.unsure = True
        elif ins.flow in ("jump", "cjump"):
            t = ins.target
            if t is None:
                out.unsure = True
            elif f.lo <= t < f.hi:
                if t <= ins.addr:
                    back.append((ins.addr, t))
            elif function_starting(b, t) is None and b.name_of(t) is None:
                out.unsure = True  # into the middle of other code: a split-off part that may jump back
        elif ins.flow == "call" and ins.target == f.lo:
            out.recursive = True
        if ins.text.startswith(("rep ", "repe ", "repne ", "repz ", "repnz ", "loop")):
            out.rep.append(ins.addr)
    for a, t in back:
        if _comes_back(code, a, t, stops):
            out.back.append((a, t))
        elif any(i.flow == "ijump" for i in insns):
            out.unsure = True  # the way back may run through a jump table
    return out


def loop_line(b, f, lo: int | None = None, hi: int | None = None) -> str | None:
    """One line for a view of the function, or of [lo, hi) inside it. It speaks of the function's own code
    only: what its callees do, and functions that call each other, are not in it."""
    lp = loops(b, f)
    if lp.unsure and not (lp.back or lp.rep):
        return None
    if lp.none:
        return f"; loops in {f.name}: none (no jump in it leads back to itself, no repeat instruction, and it does not call itself)"
    spans = sorted({(s, e) for s, e in lp.spans() if lo is None or (s < hi and e >= lo)})
    if not spans:
        if lp.unsure:
            return None
        if not (lp.back or lp.rep):  # it repeats only by calling itself
            return f"; loops in {f.name}: no jump in it leads back to itself, but it calls itself"
        return f"; loops in this range: none (the loops of {f.name} are elsewhere)" + \
            ("; it also calls itself" if lp.recursive else "")
    bits = [f"{s:#x}-{e:#x}" if s != e else f"{s:#x} (a repeat instruction)" for s, e in spans[:5]]
    more = len(spans) - len(bits)
    return "; loops (a range ends in a jump back to its start): " + ", ".join(bits) + (f", and {more} more" if more > 0 else "") + \
        ("; it also calls itself" if lp.recursive else "") + ("; an indirect jump may add others" if lp.unsure else "")


# ---------------------------------------------------------------- notes on one function's instructions
_CALL_ARG = re.compile(r"(\d)(?:st|nd|rd|th) \w+ = (0x[0-9a-f]+|\d+)(?=,|\})")
_CMP = re.compile(r"^(cmp|test|and|bt) (.+?), (0x[0-9a-f]+|\d+)$")
_MEM = re.compile(r"\[([^\]]+)\]")
_GPR = {getattr(ix.Register, n): n.lower() for n in
        ("RAX", "RBX", "RCX", "RDX", "RSI", "RDI", "RBP", "RSP", "R8", "R9", "R10", "R11", "R12", "R13", "R14", "R15")}


def _char(v: int) -> str:
    return {0x27: "a single quote", 0x22: "a double quote", 0x20: "a space", 0x5C: "a backslash"}.get(v, f"'{chr(v)}'")


def _written(b, ins) -> set[str]:
    """The general registers an instruction may write, named in full (eax counts as rax)."""
    dec = ix.Decoder(64 if b.bitness == 64 else 32, b.read(ins.addr, ins.length), ip=ins.addr)
    return {_GPR[ix.RegisterExt.full_register(u.register)]
            for u in ix.InstructionInfoFactory().info(dec.decode()).used_registers()
            if u.access in _ANY_WRITE and ix.RegisterExt.full_register(u.register) in _GPR}


def _base(mem: str) -> str | None:
    m = re.match(_REG, mem)
    return fam(m[0]) if m else None


def _callee(b, ins, name) -> str | None:
    if ins.flow in ("call", "jump") and ins.target is not None:
        return name(ins.target)
    if ins.flow in ("icall", "ijump"):
        from . import callees
        c = callees.at(b, ins.addr)
        return (c.name + b.slot_suffix) if c is not None else None
    return None


def _step(b, ins, state: dict[str, str], name) -> dict[str, str]:
    """What the tracked registers hold after one instruction. A tag says what a register is: the address of
    errno, its value, the address __ctype_b_loc returned, the class table, a class word, a masked file mode."""
    text = ins.text
    if ins.flow in ("call", "icall"):
        out = {r: t for r, t in state.items() if r in _SAVED}
        bare = _bare(_callee(b, ins, name))
        if bare == "__errno_location":
            out["rax"] = "errno_ptr"
        elif bare == "__ctype_b_loc":
            out["rax"] = "ctype_ptr"
        return out
    if ins.flow != "other" and not state:
        return state
    try:
        written = _written(b, ins)
    except Exception:  # noqa: BLE001 - cannot tell what it writes: forget everything
        return {}
    out = {r: t for r, t in state.items() if r not in written}
    mv = re.match(rf"^(mov|movzx|movsx|movsxd) ({_REG}), (.+)$", text)
    if mv:
        dst, src = fam(mv[2]), mv[3]
        sm = _MEM.search(src)
        if sm:
            base, plain = _base(sm[1]), re.fullmatch(_REG, sm[1]) is not None
            tag = state.get(base)
            if plain and tag == "errno_ptr":
                out[dst] = "errno_val"
            elif plain and tag == "ctype_ptr":
                out[dst] = "ctype_tab"
            elif tag == "ctype_tab" and "*2" in sm[1]:
                at = sm[1].replace(" ", "")
                if at.endswith("*2") and re.match(r"(?:byte|word) ptr", src):
                    out[dst] = "ctype_val"  # the 16-bit class word, or its low byte: bits as they are
                elif at.endswith("*2+1") and src.startswith("byte ptr"):
                    out[dst] = "ctype_hi"  # its high byte alone: bit 0 here is bit 8 of the word (isupper)
        elif re.fullmatch(_REG, src) and fam(src) in state:
            out[dst] = state[fam(src)]
        elif src in ("0xf000", "61440"):
            out[dst] = "mask"  # clang: mov ecx, 0xf000; and ecx, [mode]
        return out
    m = re.match(rf"^and ({_REG}), (.+)$", text)
    if m:
        r = fam(m[1])
        if m[2] in ("0xf000", "61440") or state.get(r) == "mask":
            out[r] = "mode"
        elif state.get(r) in ("ctype_val", "ctype_hi") and re.fullmatch(r"0x[0-9a-f]+|\d+", m[2]):
            out[r] = state[r]
    return out


def _states(b, f, insns: list, name) -> dict[int, dict[str, str]]:
    """The tags that hold on entry to each instruction on every path from the function's entry."""
    at = {i.addr: i for i in insns}
    states: dict[int, dict[str, str]] = {}
    work = [(insns[0].addr, {})] if insns else []
    steps = 0
    while work and steps < 20 * len(insns) + 100:
        a, st = work.pop()
        steps += 1
        ins = at.get(a)
        if ins is None:
            continue
        if a in states:
            met = {r: t for r, t in states[a].items() if st.get(r) == t}
            if met == states[a]:
                continue
            states[a] = met
        else:
            states[a] = dict(st)
        out = _step(b, ins, states[a], name)
        if ins.flow in ("jump", "cjump") and ins.target is not None:
            work.append((ins.target, out))
        if ins.flow not in ("jump", "ret", "ijump", "invalid"):
            work.append((ins.end, out))
    return states


def notes(b, f, insns: list, name, linux: bool = True) -> dict[int, list[str]]:
    """Notes by instruction address for the instructions of one function, in address order. name(addr)
    gives a function's or import's name."""
    import dataclasses
    p = program(b, name)
    out: dict[int, list[str]] = {}

    def add(a: int, text: str) -> None:
        out.setdefault(a, []).append("{" + text + "}")
    states = _states(b, f, insns, name) if linux else {}
    sysv = b.bitness == 64 and b.format.startswith(("ELF", "Mach-O"))
    for k, ins in enumerate(insns):
        text = ins.text
        state = states.get(ins.addr, {})
        callee = _callee(b, ins, name)
        bare = _bare(callee)
        leaves = ins.flow == "jump" and ins.target is not None and not f.lo <= ins.target < f.hi
        # --- calls, and jumps that are calls
        if ins.flow in ("call", "icall") or leaves:
            if sysv and linux and bare in CONST_ARGS and callee and _SUFFIX.search(callee):
                as_call = insns[:k] + [dataclasses.replace(ins, flow="call")]
                for m in _CALL_ARG.finditer(glosses.call_args(as_call, k) or ""):
                    idx, v = int(m[1]) - 1, int(m[2], 0)
                    what, table = CONST_ARGS[bare].get(idx, (None, None))
                    val = None if what is None else table(v) if callable(table) else table.get(v)
                    if val:
                        add(ins.addr, f"{bare}: {what} {v} = {val}")
            g = function_starting(b, ins.target) if ins.target is not None else None
            if g is not None and not _stub(b, g) and g.lo != f.lo:
                if leaves and any(i.flow in ("jump", "cjump") and i.target is not None and f.lo < i.target < f.hi
                                  for i in _insns(b, p, g).values()):
                    continue  # a split-off part of this function that jumps back in: not a call
                if g.lo in p.noreturn:
                    # not "exits": a function that only loops forever never returns either
                    add(ins.addr, "never returns: no path in it reaches a return")
                n = arity(b, g, name)
                if n is not None:
                    add(ins.addr, "reads no argument registers" if n == 0 else f"reads only {', '.join(_ARG_NAMES[:n])}")
            gone = g is not None and g.lo in p.noreturn or _exits(callee)  # nothing comes back from it
            if leaves and not gone and (g is not None and g.lo != f.lo or callee and _SUFFIX.search(callee)):
                add(ins.addr, f"a tail call: its result goes to {f.name}'s caller")
            continue
        # --- an address of a function used as a value
        if ins.flow == "other" and ins.mnemonic == "lea":  # position-independent code takes an address with lea
            for r in ins.refs:
                g = function_starting(b, r) if f"[{r:#x}]" in text else None
                if g is not None and not _stub(b, g) and b.section_for(r) is not None and b.section_for(r).exec:
                    add(ins.addr, f"address of {g.name} taken, not called here")
        # --- compares
        m = _CMP.match(text)
        if m:
            op, left, v = m[1], m[2], int(m[3], 0)
            mem = _MEM.search(left)
            base = _base(mem[1]) if mem else None
            reg = fam(left) if re.fullmatch(_REG, left) else None
            whole = bool(mem) and re.fullmatch(_REG, mem[1]) is not None  # [rax], not [rax+8]
            if op == "cmp" and v in ERRNO and ((whole and state.get(base) == "errno_ptr") or state.get(reg) == "errno_val"):
                add(ins.addr, f"errno {v} = {ERRNO[v]}")
            elif op == "cmp" and state.get(reg) == "mode" and v in FILE_TYPE:
                add(ins.addr, f"if this is a file mode masked with 0xf000: {v:#x} = {FILE_TYPE[v]}")
            elif op in ("test", "and", "bt") and (state.get(reg) in ("ctype_val", "ctype_hi")
                                                  or (mem and state.get(base) == "ctype_tab" and "*2" in mem[1])):
                bits = 1 << v if op == "bt" and v < 16 else v
                if state.get(reg) == "ctype_hi" or mem and mem[1].replace(" ", "").endswith("+1") and "byte" in left:
                    bits <<= 8  # the table's high byte, loaded or tested alone
                names = [n for bit, n in CTYPE.items() if bits & bit]
                if names and not bits & ~sum(CTYPE):
                    add(ins.addr, "character class: " + " or ".join(names))
            elif op == "cmp" and 0x20 <= v < 0x7F and (left.startswith("byte ptr") or _BYTE_REG.match(left)):
                add(ins.addr, f"{v:#x} = {_char(v)}")
    return out
