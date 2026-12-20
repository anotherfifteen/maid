"""What the program does to the outside, by the library calls its code makes (real-tools bench
2026-12-20, fix 5: reports left inputs, outputs and effects implicit, scattered over call notes).

For each kind of effect (writes output, reads input, opens files, ...) the imports of that kind the
code calls, the functions that call them, and which of those main reaches (bottomup.distances), so
the rollup and the report can say "the program prints with fputs, from sub_2740 (2 calls from
main)" with an address-backed line. Only direct calls to imports count; what a library does inside
itself, or a call through a pointer, is not seen.
"""

from __future__ import annotations

from . import bottomup
from .demangle import demangle
from .inventory import function_at

KINDS: dict[str, tuple[str, ...]] = {
    "writes output": ("printf", "__printf_chk", "vprintf", "puts", "putchar", "putc", "fputs", "fputc", "fwrite",
                      "fprintf", "__fprintf_chk", "vfprintf", "__vfprintf_chk", "fflush", "write", "writev",
                      "dprintf", "perror", "fputs_unlocked", "fwrite_unlocked", "putchar_unlocked",
                      "_IO_putc", "warn", "warnx", "err", "errx", "verr", "verrx", "error",
                      "std::ostream", "std::basic_ostream", "std::__ostream_insert", "std::endl"),
    "reads input": ("read", "fread", "fgets", "fgetc", "getc", "getchar", "getline", "getdelim", "scanf",
                    "__isoc99_scanf", "fscanf", "__isoc99_fscanf", "ungetc", "fread_unlocked", "getc_unlocked",
                    "_IO_getc", "std::istream", "std::basic_istream", "std::getline"),
    "opens, inspects or changes files": (
        "fopen", "fopen64", "freopen", "freopen64", "fdopen", "open", "open64", "openat", "openat64", "creat",
        "fclose", "close", "stat", "stat64", "lstat", "fstat", "fstat64", "__xstat", "__fxstat", "__lxstat",
        "access", "opendir", "readdir", "readdir64", "closedir", "unlink", "remove", "rename", "mkdir", "rmdir",
        "chmod", "fseek", "fseeko", "fseeko64", "ftell", "ftello", "lseek", "lseek64", "mmap", "mmap64",
        "truncate", "ftruncate", "realpath", "std::basic_ifstream", "std::basic_ofstream", "std::basic_filebuf"),
    "allocates memory": ("malloc", "calloc", "realloc", "reallocarray", "free", "strdup", "strndup",
                         "aligned_alloc", "posix_memalign", "operator new", "operator new[]", "operator delete",
                         "operator delete[]"),
    "ends or controls the process": ("exit", "_exit", "_Exit", "abort", "atexit", "signal", "sigaction",
                                     "raise", "kill", "setjmp", "longjmp", "__cxa_throw"),
    "starts programs": ("system", "popen", "fork", "vfork", "execve", "execvp", "execl", "execlp", "posix_spawn",
                        "posix_spawnp", "waitpid", "wait"),
    "reads the environment or the clock": ("getenv", "secure_getenv", "setenv", "time", "clock",
                                           "clock_gettime", "gettimeofday", "localtime", "localtime_r", "gmtime",
                                           "gmtime_r", "strftime", "setlocale", "isatty", "getpid", "getuid"),
    "uses the network": ("socket", "connect", "bind", "listen", "accept", "send", "sendto", "recv", "recvfrom",
                         "getaddrinfo", "gethostbyname"),
}
_KIND_OF = {n: k for k, names in KINDS.items() for n in names}
MAX_CALLERS = 6
MAX_LINES = 60


def kind_of(import_name: str) -> tuple[str, str] | None:
    """(effect kind, the name to show) for an import, by its C name or its demangled C++ name."""
    bare = import_name.split("@")[0]
    k = _KIND_OF.get(bare) or _KIND_OF.get(bare.lstrip("_"))
    if k:
        return k, bare
    if bare.startswith("_Z"):
        d = demangle(bare) or ""
        head = d.split("(")[0]
        for prefix, kind in _KIND_OF.items():
            if head == prefix or head.startswith((prefix + "::", prefix + "<")):
                return kind, f"{bare} ({head[:80]})"
        if "std::operator<<" in head and "ostream" in d:
            return "writes output", f"{bare} (std::operator<<)"
        if "std::operator>>" in head and "istream" in d:
            return "reads input", f"{bare} (std::operator>>)"
    return None


def scan(b, funcs: list[tuple[int, int]] | None = None) -> list[str]:
    """One evidence line per effect kind and import: who calls it, and how far main is."""
    names: dict[int, str] = dict(b.plt_names())
    names.update({a: n for a, n in getattr(b, "got_names", {}).items()})
    want = {a: kind_of(n) for a, n in names.items()}
    want = {a: k for a, k in want.items() if k}
    if not want:
        return []
    if funcs is None:
        from .inventory import inventory
        funcs = [(it.lo, it.hi) for it in inventory(b) if it.kind == "func"]
    sweep = b.sweep()
    dist = bottomup.distances(bottomup.main_of(b), bottomup.call_edges(sweep, funcs), bottomup.ref_edges(sweep, funcs))
    by: dict[tuple[str, str], dict[str, int | None]] = {}
    xr = b.xref_index()
    for a, (kind, shown) in want.items():
        for ins in xr.get(a, []):
            if ins.flow not in ("call", "icall", "jump", "ijump"):
                continue
            f = function_at(b, ins.addr)
            if f is None:
                continue
            by.setdefault((kind, shown), {})[f.name] = dist.get(f.lo)
    lines = []
    for kind in KINDS:
        for (k, shown), callers in sorted(by.items()):
            if k != kind:
                continue
            near = sorted(callers.items(), key=lambda kv: (kv[1] is None, kv[1] or 0, kv[0]))
            shown_callers = ", ".join(f"{n} ({_how_far(d)})" for n, d in near[:MAX_CALLERS])
            more = f" and {len(near) - MAX_CALLERS} more" if len(near) > MAX_CALLERS else ""
            lines.append(f"{kind}: {shown} is called by {shown_callers}{more}")
    if lines:
        lines.append("; direct calls to imports only: a library's own calls inside itself, and calls through "
                     "pointers, are not seen")
    return lines


def _how_far(d: int | None) -> str:
    if d is None:
        return "not reached from main"
    return "main" if d == 0 else f"{d} call{'s' if d > 1 else ''} from main"


CLAIM_MARK = "The program "
EFFECT_WORDS = {k: k for k in KINDS}


def claims(rec: dict, claim, cite, cap: int = 16) -> list[dict]:
    """One claim per effect kind: the imports of that kind and their nearest caller, each line cited."""
    ev = rec["ev_id"]
    rows: dict[str, list[str]] = {}
    for ln in rec["text"].splitlines():
        kind = ln.split(":", 1)[0]
        if kind in KINDS:
            rows.setdefault(kind, []).append(ln)
    out = []
    for kind, lines in rows.items():
        parts = []
        for ln in lines[:8]:
            what, rest = ln.split(": ", 1)[1].split(" is called by ", 1)
            first = rest.split(", ")[0].split(" and ")[0]
            fn = first.split(" (")[0]
            parts.append(f"{what.split(' (')[0]} (from " + (f"main, {fn})" if "(main)" in first else f"{fn})"))
        out.append(claim(f"{CLAIM_MARK}{kind}: it calls {', '.join(parts)}.", "behavior",
                         [cite(ev, ln) for ln in lines[:8]]))
    return out[:cap]
