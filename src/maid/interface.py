"""The program's command-line interface, read by rules from the code (real-tools bench, 2026-12-20).

The 9B never listed a tool's options: jo's getopt string, cmark's `--to` and xxhsum's `--check`
were in the evidence, scattered over many functions, and no report said "the program accepts
these options". This pass collects, with the address of each:

- getopt/getopt_long/getopt_long_only calls: the option string (each letter, `:` = takes a value)
  and the long-option table (`struct option`: name, has_arg, flag, val);
- option-like string literals the code references (`-c`, `--width`, `--style=`): the usual way a
  program compares argv by hand (strcmp, strncmp, its own helper), and they survive inlining;
- usage and help text the code references;
- exit statuses: exit/_exit/err/errx calls whose status is a constant.

Everything is read from bytes and instructions, not guessed; a call whose argument is not a constant
in the few instructions before it is left out, and the text says what each list covers.
"""

from __future__ import annotations

import dataclasses
import re

from .binary import escape
from .glosses import call_args
from .inventory import function_at
from .names import safe_name

GETOPT = ("getopt", "getopt_long", "getopt_long_only")
EXITS = ("exit", "_exit", "_Exit", "quick_exit", "err", "errx", "verr", "verrx", "error")
OPTION_RE = re.compile(r"^--?[A-Za-z0-9?][A-Za-z0-9_.-]{0,40}(?:=[A-Za-z0-9_.,-]{0,40})?$")
USAGE_RE = re.compile(r"\busage\b|^\s*-{1,2}[a-z].{0,60}\s{2,}\S", re.I | re.M)
MAX_STR = 200
MAX_OPTIONS = 200
MAX_LONG = 200
MAX_EXIT_SITES = 40
MAX_LINES = 80  # evidence lines kept (the triage task's context)
# how the rules' claims from these lines begin: report.py gathers them into the Interface list
CLAIM_MARKS = ("The program reads its command-line options with ", "The program accepts the long option",
               "uses the option-like strings ", "uses the usage/help text ", "The program can exit with status ")
_BACK = 24  # instructions to look back from a call for its arguments


def _cstr(b, addr: int, cap: int = MAX_STR) -> str | None:
    """The NUL-terminated ASCII text at addr, or None when it is not printable text."""
    raw = b.read(addr, cap + 1)
    if not raw:
        return None
    end = raw.find(b"\0")
    if end <= 0:
        return None
    s = raw[:end]
    if any(c < 0x20 and c not in (9, 10, 13) or c > 0x7E for c in s):
        return None
    return s.decode("ascii")


def _owner(b, addr: int) -> str:
    f = function_at(b, addr)
    return f.name if f else f"{addr:#x}"


def _import_sites(b, names) -> list[tuple[str, int, list, int]]:
    """(import name, call address, the instructions around it, index of the call) for direct calls to
    the PLT stubs or through the GOT slots of these imports."""
    want = set(names)
    targets: dict[int, str] = {}
    for addr, n in b.plt_names().items():
        if n in want:
            targets[addr] = n
    for addr, n in getattr(b, "got_names", {}).items():
        if n in want:
            targets[addr] = n
    out = []
    xr = b.xref_index()
    for t, name in targets.items():
        for ins in xr.get(t, []):
            if ins.flow not in ("call", "jump", "icall", "ijump"):  # icall: through the GOT (-fno-plt, _start)
                continue
            insns = _around(b, ins.addr)
            k = next((i for i, x in enumerate(insns) if x.addr == ins.addr), None)
            if k is not None:
                out.append((name, ins.addr, insns, k))
    return sorted(out, key=lambda r: r[1])


def _around(b, addr: int) -> list:
    """The instructions of the function holding addr, up to and including it (or a window)."""
    f = function_at(b, addr)
    lo = f.lo if f else max(0, addr - 0x100)
    lo = max(lo, addr - 0x400)
    return [i for i in b.decode(lo, addr + 16) if i.addr <= addr]


_ARG_RE = re.compile(r"(\d)(?:st|nd|rd|th) (\w+) = (address 0x[0-9a-f]+|0x[0-9a-f]+|-?\d+)")


_WORD_ARG_RE = re.compile(r"(\d+)(?:st|nd|rd|th) = (address 0x[0-9a-f]+|0x[0-9a-f]+|-?\d+)(?=,|\})")
_REG_ARG_RE = re.compile(r"(\d)(?:st|nd|rd|th) (\w+) = (r\w+|e\w+)(?=,|\})")  # the register itself, as it is at the call
_LEA_RE = re.compile(r"^lea (\w+), \[")
_FULL = {"ebx": "rbx", "ebp": "rbp", "r12d": "r12", "r13d": "r13", "r14d": "r14", "r15d": "r15"}


def _args(b, insns: list, k: int) -> dict[int, str]:
    """Argument number (1-based) -> "address 0x..." or a constant, from glosses.call_args. An argument
    copied from a callee-saved register (an option string kept in r14 across a getopt loop) is followed
    back to the last `lea` of an address into that register, with no other write to it in between."""
    if insns[k].flow != "call":  # a call through the import's GOT slot reads its arguments the same way
        insns = [*insns[:k], dataclasses.replace(insns[k], flow="call")]
    text = call_args(b, insns, k) or ""
    if b.bitness == 32:  # words on the stack: a constant address is pushed as a plain number
        out = {}
        for m in _WORD_ARG_RE.finditer(text):
            n = None if m[2].startswith("address") else int(m[2], 0)
            out[int(m[1])] = f"address {n:#x}" if n is not None and b.section_for(n) is not None else m[2]
        return out
    out = {int(m[1]): m[3] for m in _ARG_RE.finditer(text)}
    for m in _REG_ARG_RE.finditer(text):
        n, reg = int(m[1]), _FULL.get(m[3], m[3])
        if n in out or reg not in ("rbx", "rbp", "r12", "r13", "r14", "r15"):
            continue
        for ins in reversed(insns[:k]):
            parts = ins.text.split(" ", 1)
            if parts[0] in ("push", "cmp", "test", "bt"):  # read the register, never write it
                continue
            dest = parts[1].split(",")[0].strip() if len(parts) > 1 else ""
            if _FULL.get(dest, dest) != reg:
                continue
            lm = _LEA_RE.match(ins.text)
            if lm and ins.refs and ("rip" in ins.text or re.search(r"\[0x[0-9a-f]+\]$", ins.text)):
                out[n] = f"address {ins.refs[0]:#x}"
            break  # the last write to the register decides; anything else is not a constant address
    return out


def _int(v: str | None) -> int | None:
    if v is None or v.startswith("address"):
        return None
    try:
        return int(v, 0)
    except ValueError:
        return None


def _addr(v: str | None) -> int | None:
    return int(v.split()[1], 16) if v and v.startswith("address") else None


def expand_optstring(s: str) -> list[str]:
    """getopt's option string as options: "ab:c::" -> -a, -b <value>, -c [value]."""
    out, i = [], 0
    s = s.lstrip("+-:")
    while i < len(s):
        ch = s[i]
        i += 1
        if ch == ":":
            continue
        colons = 0
        while i < len(s) and s[i] == ":":
            colons += 1
            i += 1
        out.append(f"-{ch}" + (" <value>" if colons == 1 else " [value]" if colons >= 2 else ""))
    return out


def long_options(b, table: int) -> list[tuple[str, int, int | None, int]]:
    """struct option entries at table: (name, has_arg, flag pointer, val), until the zero entry."""
    ptr = b.bitness // 8
    size = 2 * ptr + 2 * 4 if ptr == 4 else 32
    out = []
    for n in range(MAX_LONG):
        at = table + n * size
        raw = b.read(at, size)
        if len(raw) < size:
            break
        name_p = b.pointer_at(at) or int.from_bytes(raw[:ptr], "little")
        if not name_p:
            break
        name = safe_name(_cstr(b, name_p, 64) or "")  # the program's own text: it must not end a line of a record
        if not name:
            break
        has_arg = int.from_bytes(raw[ptr:ptr + 4], "little", signed=True)
        flag_off = ptr + 4 if ptr == 4 else 16
        flag = b.pointer_at(at + flag_off) or int.from_bytes(raw[flag_off:flag_off + ptr], "little") or None
        val = int.from_bytes(raw[flag_off + ptr:flag_off + ptr + 4], "little", signed=True)
        if has_arg not in (0, 1, 2):
            break
        out.append((name, has_arg, flag, val))
    return out


def _val(v: int) -> str:
    return f"'{chr(v)}'" if 0x21 <= v < 0x7F else str(v)


def scan(b) -> list[str]:
    """The evidence lines, one fact per line, each with its address."""
    if b.arch not in ("x86-64", "x86", "amd64", "i386") and getattr(b, "bitness", 64) not in (32, 64):
        return []
    lines: list[str] = []
    for name, site, insns, k in _import_sites(b, GETOPT):
        a = _args(b, insns, k)
        opt_p, long_p = _addr(a.get(3)), _addr(a.get(4))
        where = f"{name} call at {site:#x} in {_owner(b, site)}"
        s = _cstr(b, opt_p) if opt_p is not None else None
        if s is not None:
            opts = expand_optstring(s)
            lines.append(f'{where}: option string "{s}" at {opt_p:#x} = {", ".join(opts) or "no short options"}')
        else:
            lines.append(f"{where}: option string not a constant here")
        if long_p is not None and name != "getopt":
            for lname, has_arg, flag, val in long_options(b, long_p):
                arg = ("no value", "a value", "an optional value")[has_arg]
                lines.append(f"long option --{lname} (takes {arg}; "
                             + (f"sets the int at {flag:#x} to {val}" if flag else f"getopt returns {_val(val)}")
                             + f") in the table at {long_p:#x}")
    seen: set[str] = set()
    opts: list[str] = []
    usage: list[str] = []
    xr = b.xref_index()
    for t in sorted(xr):
        sec = b.section_for(t)
        if sec is None or b.in_code(t):
            continue
        s = _cstr(b, t)
        if not s or b.read(t - 1, 1) not in (b"\0", b""):  # the tail of a longer string (merged), not its own
            continue
        users = sorted({_owner(b, i.addr) for i in xr[t]})
        if OPTION_RE.match(s) and s not in seen and len(opts) < MAX_OPTIONS:
            seen.add(s)
            opts.append(f'option-like string "{s}" at {t:#x}, used in {", ".join(users[:4])}')
        elif USAGE_RE.search(s) and len(s) >= 8 and len(usage) < 20:
            first = s.strip().splitlines()[0][:160] if s.strip() else s[:160]
            more = f" (+{s.count(chr(10))} more lines)" if s.count("\n") > 1 else ""
            usage.append(f'usage/help text at {t:#x}, used in {", ".join(users[:4])}: "{escape(first)}"{more}')
    lines += opts + usage
    exits: dict[str, list[str]] = {}
    for name, site, insns, k in _import_sites(b, EXITS)[: MAX_EXIT_SITES * 4]:
        st = _int(_args(b, insns, k).get(1))
        if st is None:
            continue
        exits.setdefault(f"{name}({st})", []).append(f"{site:#x} in {_owner(b, site)}")
    for call, sites in sorted(exits.items()):
        lines.append(f"{call} called at {', '.join(sites[:6])}" + (f" and {len(sites) - 6} more" if len(sites) > 6 else ""))
    if lines:
        lines.append("; options: getopt strings and tables, and option-like strings the code references; "
                     "a program that builds option names at run time or compares them byte by byte shows fewer")
    return lines


_GETOPT_LINE = re.compile(r'^(\w+) call at (0x[0-9a-f]+) in (\S+): option string "(.*)" at (0x[0-9a-f]+) = (.+)$')
_LONG_LINE = re.compile(r"^long option (--\S+) \((takes [^;]+);")
_OPT_LINE = re.compile(r'^option-like string "(.+)" at (0x[0-9a-f]+), used in (.+)$')
_USAGE_LINE = re.compile(r'^usage/help text at (0x[0-9a-f]+), used in ([^:]+): "(.*)"')
_EXIT_LINE = re.compile(r"^(\w+)\((-?\d+)\) called at (0x[0-9a-f]+) in (\S+?),?(?: |$)")
PER_CLAIM = 8  # cites per claim (validator.MAX_CITES)


def claims(rec: dict, claim, cite) -> list[dict]:
    """The rules' claims from one cli.interface record: each quotes the lines it rests on."""
    ev, out = rec["ev_id"], []
    lines = rec["text"].splitlines()
    for ln in lines:
        m = _GETOPT_LINE.match(ln)
        if m:
            out.append(claim(f'{CLAIM_MARKS[0]}{m[1]} in {m[3]} (option string "{m[4]}"): {m[6]}.', "behavior",
                             [cite(ev, ln)]))
    longs = [(ln, m) for ln in lines if (m := _LONG_LINE.match(ln))]
    for i in range(0, len(longs), PER_CLAIM):
        part = longs[i:i + PER_CLAIM]
        what = ", ".join(f"{m[1]} ({m[2]})" for _, m in part)
        out.append(claim(f"{CLAIM_MARKS[1]}{'s' if len(part) > 1 else ''} {what}.", "behavior",
                         [cite(ev, ln) for ln, _ in part]))
    by_fn: dict[str, list] = {}
    for ln in lines:
        m = _OPT_LINE.match(ln)
        if m:
            by_fn.setdefault(m[3], []).append((ln, m))
    for fns, rows in by_fn.items():
        for i in range(0, len(rows), PER_CLAIM):
            part = rows[i:i + PER_CLAIM]
            what = ", ".join(f'"{m[1]}"' for _, m in part)
            out.append(claim(f"{fns} {CLAIM_MARKS[2]}{what}.", "data", [cite(ev, ln) for ln, _ in part]))
    usage = [(ln, m) for ln in lines if (m := _USAGE_LINE.match(ln))]
    usage.sort(key=lambda r: "usage" not in r[1][3].lower())  # the "Usage:" line first
    for ln, m in usage[:4]:
        out.append(claim(f'{m[2]} {CLAIM_MARKS[3]}"{m[3]}".', "data", [cite(ev, ln)]))
    for ln in lines:
        m = _EXIT_LINE.match(ln)
        if m:
            out.append(claim(f"{CLAIM_MARKS[4]}{m[2]}: {m[1]}({m[2]}) is called at {m[3]} in {m[4]}.", "behavior",
                             [cite(ev, ln)]))
    return out
