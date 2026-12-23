"""Computed values as evidence for the writer: what symbolic execution finds in one function.

The symbolic checker (claimcheck.py) catches a misreading after it is written. Most of the false
claims the gate keeps are misreadings of values code can compute: the caller's input placed in the
wrong argument register, two stack buffers taken for one, a return value read backwards
(docs/ACCURACY.md). The rules-first design fixed the call graph by giving the model the facts
instead of checking its guesses; `values.view` does that for values. One record per function:

    0x1699: call strcmp  ; {1st rdi = [rsi0+8]: from this function's 2nd argument; 2nd rsi = [0x3db0]: not from its arguments}
    ; stack buffers written: read at 0x15a5 -> rsp0-0x118; strcpy at 0x15dd -> rsp0-0x158 (2 different buffers)
    ; eax when it returns: 0 | 1

`rdi0` is rdi on entry, `[a]` is memory at a, `ret@0x..` is what the call there returned. Every line
is what the executor computed on the paths it followed (loops twice, see symex.py); a value it does
not know is left out, never guessed. Off unless the run turns it on (`--values on`): it changes what
the writer sees, so its effect needs a graded run (docs/DECISIONS.md).
"""

from __future__ import annotations

import re

from . import symex as sx
from .glosses import arity
from .symex import S

ARGREGS = ("rdi", "rsi", "rdx", "rcx", "r8", "r9")
WIN_ARGREGS = ("rcx", "rdx", "r8", "r9")
ORD = ("1st", "2nd", "3rd", "4th", "5th", "6th")
MAX_LINES = 40
MAX_VALUE = 60  # characters of one value: longer ones say less than the instruction does
# calls that fill a buffer, with the argument that is its address
FILLERS = {"read": 1, "fgets": 0, "gets": 0, "recv": 1, "fread": 0, "memset": 0, "strcpy": 0, "strncpy": 0,
           "memcpy": 0, "memmove": 0, "strcat": 0, "strncat": 0, "sprintf": 0, "snprintf": 0, "__strcpy_chk": 0,
           "__memcpy_chk": 0, "__strcat_chk": 0, "__sprintf_chk": 0, "__snprintf_chk": 0, "__read_chk": 1}


def _stack(a: sx.X) -> bool:
    c, terms = sx._lin_parts(a)
    return terms == {S("rsp0"): 1}


def origin(binary, v: sx.X, regs: tuple[str, ...]) -> str:
    """Where a value comes from, in words the claim can repeat; "" when that is not known."""
    if v.opaque:
        return ""
    if v.const is not None:
        s = binary.string_at(v.const) if v.const >= 0x1000 else None
        return "a constant" + (f', the string "{s[:40]}"' if s else "")
    if _stack(v):
        return "a buffer in this function's stack frame"
    names = v.syms()
    args = [ORD[k] for k, r in enumerate(regs) if r + "0" in names]
    calls = sorted(n[4:] for n in names if n.startswith("ret@"))
    for k, r in enumerate(regs):
        if v is S(r + "0"):
            return f"this function's own {ORD[k]} argument, passed on"
    if args:
        return "from this function's " + " and ".join(args) + " argument"
    if calls:
        return "from the result of the call at " + ", ".join(calls[:2])
    if all(n.startswith(("rsp0", "rbp0", "[", "fs:", "gs:")) for n in names):
        return "not from its arguments"
    return ""


def render(binary, f, ex: sx.Executor) -> tuple[list[str], dict]:
    """(lines, result) for function f, or ([], {}) when there is nothing computed worth showing."""
    if binary.bitness != 64:
        return [], {}
    regs = WIN_ARGREGS if sx.win64(binary) else ARGREGS
    paths = ex.run(f.lo, f.lo, f.hi)
    done = [p for p in paths if p.end in ("ret", "exit", "tail")]
    if not done:
        return [], {}
    cut = any(p.end in ("cap", "unknown") for p in paths)
    calls: dict[int, dict] = {}
    for p in paths:
        prev = 0
        for c in p.calls:
            set_here = {fam for _, fam, _, n in p.writes if prev < n <= c.n}
            row = calls.setdefault(c.site, {"name": c.name or (f"sub_{c.target:x}" if c.target else "through a pointer"), "args": {}})
            takes = arity(c.name) if c.name else None
            for k, r in enumerate(regs[:len(c.args)][:takes]):
                # an argument is shown when the code set it since the last call. A register still holding
                # this function's own argument is passed over (it may or may not be one of the callee's);
                # the list stops at the first register that is neither: a leftover of the last call
                if k >= 4:
                    break
                if r in set_here or takes is not None:  # a known import reads every register it takes
                    row["args"].setdefault(k, set()).add(c.args[k])
                elif c.args[k] is not S(r + "0"):
                    break
            prev = c.n
    lines, result = [], {"calls": [], "returns": [], "buffers": []}
    for site in sorted(calls):
        row = calls[site]
        parts = []
        for k in sorted(row["args"]):
            vals = row["args"][k]
            if len(vals) != 1:
                continue  # it differs between paths: the instruction lines say more than a list would
            v = next(iter(vals))
            text = sx.show(v)
            if v.opaque or len(text) > MAX_VALUE:
                continue
            where = origin(binary, v, regs)
            dec = f" = {v.const}" if v.const is not None and 9 < v.const < 0x1000 else ""
            parts.append(f"{ORD[k]} {regs[k]} = {text}{dec}" + (f": {where}" if where else ""))
        if parts:
            lines.append(f"{site:#x}: call {row['name']}  ; {{{'; '.join(parts)}}}")
            result["calls"].append({"site": site, "name": row["name"], "args": parts})
    bufs = []
    for p in done:
        for c in p.calls:
            k = FILLERS.get(c.name or "")
            if k is not None and k < len(c.args) and _stack(c.args[k]) and (c.site, c.name, c.args[k]) not in bufs:
                bufs.append((c.site, c.name, c.args[k]))
    bufs.sort(key=lambda b: b[0])
    if len(bufs) >= 2:
        n = len({a for _, _, a in bufs})
        lines.append("; stack buffers written: " + "; ".join(f"{nm} at {site:#x} -> {sx.show(a)}" for site, nm, a in bufs[:6])
                     + (f" ({n} different buffers)" if n > 1 else " (the same buffer)"))
        result["buffers"] = [{"site": s, "call": nm, "at": sx.show(a)} for s, nm, a in bufs[:6]]
    rets = [sx.trunc(p.ret, 32) for p in done if p.end == "ret" and p.ret is not None]
    if rets and not cut:
        shown = list(dict.fromkeys(sx.show(r) for r in rets if not r.opaque))
        if all(r is sx.trunc(S("rax0"), 32) for r in rets):
            lines.append("; eax when it returns: untouched on every path (the function returns no value of its own)")
            result["returns"] = ["none"]
        elif shown and len(shown) <= 6 and all(len(t) <= MAX_VALUE for t in shown) and not any(r.opaque for r in rets):
            lines.append("; eax when it returns: " + " | ".join(shown))
            result["returns"] = shown
    if not lines:
        return [], {}
    head = (f"; values computed for function {f.name} [{f.lo:#x}, {f.hi:#x}) by following its paths: rdi0 is rdi on "
            f"entry, [a] is memory at a, ret@0x.. is what the call there returned"
            + ("; some paths were cut at the loop cap" if cut else ""))
    return [head] + lines[:MAX_LINES], result


_AT = re.compile(r"^(?:; B\d+ at )?(0x[0-9a-f]+)\b")
_GOTO = re.compile(r"goto (?:B\d+ at )?(0x[0-9a-f]+)")
_ELSE = re.compile(r"else (?:B\d+ at )?(0x[0-9a-f]+)")
PART_CHARS = 3800  # of one part's record: it shares the prompt with the part's own disassembly
CALL_LOST = ("rcx", "rdx", "rsi", "rdi", "r8", "r9", "r10", "r11")
MAX_INTO = 8  # branches from outside a part that are listed


def entry_values(paths: list, lo: int) -> dict[str, sx.X]:
    """Registers whose value is the same on every followed path that first reaches lo, by family.
    Only registers the function wrote before lo: the others still hold what the function was given."""
    seen: list[dict[str, sx.X]] = []
    for p in paths:
        if lo not in p.trace:
            continue
        k = p.trace.index(lo)  # instructions run before the first visit; each write and call has its step
        regs: dict[str, sx.X] = {}
        done = [(n, 0, fam, v) for _, fam, v, n in p.writes if n <= k] + [(c.n, 1, "", c) for c in p.calls if c.n <= k]
        for _, call, fam, v in sorted(done, key=lambda e: e[:2]):
            if call:  # what a call leaves is its result; the registers it may overwrite are unknown
                for r in CALL_LOST:
                    regs[r] = S(f"?lost {r}")
                regs["rax"] = v.ret
            else:
                regs[fam] = v
        seen.append(regs)
    if not seen:
        return {}
    return {r: v for r, v in seen[0].items() if all(o.get(r) is v or o.get(r) == v for o in seen[1:])}


def part_lines(binary, f, lo: int, hi: int, cfg_lines: list[str], value_lines: list[str], paths: list) -> list[str]:
    """What code computes about [lo, hi), one part of the long function f: how the part is reached, what
    the registers it reads hold on entry, its branches as conditions, and the values its calls receive.

    A part is read on its own (chunks.py), so its writer sees neither the condition that leads into it nor
    where a register was set, and a long function's cfg.view does not fit beside it. Most model claims
    about real tools are written from parts, and they are false more often than claims about whole
    functions: 108 of 165 against 103 of 139 on 25 unseen programs."""
    def inside(a: str) -> bool:
        return lo <= int(a, 16) < hi

    body, into, keep = [], [], False
    for ln in cfg_lines[1:]:
        m = _AT.match(ln)
        if m:
            keep = inside(m[1])
        if keep:
            body.append(ln)
        elif m and any(inside(x[1]) for x in (_GOTO.search(ln), _ELSE.search(ln)) if x):
            into.append(ln)
    out = []
    if into:
        out.append("; branches elsewhere in the function that lead into this part:")
        out += into[:MAX_INTO]
    regs = []
    for r, v in sorted(entry_values(paths, lo).items()):
        text = sx.show(v)
        if r in ("rsp", "rbp") or v.opaque or len(text) > MAX_VALUE:
            continue
        where = origin(binary, v, WIN_ARGREGS if sx.win64(binary) else ARGREGS)
        regs.append(f"{r} = {text}" + (f" ({where})" if where else ""))
    if regs:
        out.append("; on entry to this part, on the paths followed: " + "; ".join(regs[:8]))
    if body:
        out.append("; its blocks and branches:")
        out += body
    calls = [ln for ln in value_lines if (m := _AT.match(ln)) and inside(m[1])]
    if calls:
        out.append("; values its calls receive:")
        out += calls
    if not out:
        return []
    head = (f"; computed for the part [{lo:#x}, {hi:#x}) of function {f.name} by following its paths: rdi0 is rdi "
            "when the function was entered, [a] is memory at a, ret@0x.. is what the call there returned")
    kept, room = [head], PART_CHARS - len(head)
    for ln in out:
        room -= len(ln) + 1
        if room < 0:
            kept.append("; (more was computed than fits here)")
            break
        kept.append(ln)
    return kept
