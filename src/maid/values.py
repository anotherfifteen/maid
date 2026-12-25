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

from . import argregs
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


def _at(a: sx.X) -> tuple[int, int]:
    return sx._lin_parts(a)[0], a.w


def origin(binary, v: sx.X, regs: tuple[str, ...], reads: dict[str, set[str]] | None = None) -> str:
    """Where a value comes from, in words the claim can repeat; "" when that is not known.
    reads: for a value named by the read that gave it, what the address it was read from depends on."""
    if v.opaque:
        return ""
    if v.const is not None:
        s = binary.string_at(v.const) if v.const >= 0x1000 else None
        return "a constant" + (f', the string "{s[:40]}"' if s else "")
    if _stack(v):
        return "a buffer in this function's stack frame"
    names = v.syms()
    names = set(names).union(*(reads[n] for n in names if n in reads)) if reads else names
    args = [ORD[k] for k, r in enumerate(regs) if r + "0" in names]
    calls = sorted(n[4:] for n in names if n.startswith("ret@"))
    for k, r in enumerate(regs):
        if v is S(r + "0"):
            return f"this function's own {ORD[k]} argument, passed on"
    if args:
        return "from this function's " + " and ".join(args) + " argument"
    if calls:
        return "from the result of the call at " + ", ".join(calls[:2])
    if v.op == "ld" and _stack(v.a[0]) and sx.signed(*_at(v.a[0])) >= (0x28 if regs is WIN_ARGREGS else 8):
        return "passed to this function on the stack"
    # a variable of its own may hold an argument that it put there
    if all(n.startswith(("[", "fs:", "gs:")) and "rsp0" not in n for n in names):
        return "not from its arguments"
    return ""


WHEN = " as it was when read"  # said of a place in memory that other code may have written since the function began


def _received(binary, k: int, regs: tuple[str, ...], v: sx.X, reads: dict[str, set[str]] | None = None, when: str = "") -> str:
    """One argument of a call line: which it is, its value and where that comes from."""
    where = origin(binary, v, regs, reads)
    if when and where.startswith(("not from", "passed to")):  # the function, too, may have written there since
        where = ""
    dec = f" = {v.const}" if v.const is not None and 9 < v.const < 0x1000 else ""
    return f"{ORD[k]} {regs[k]} = {sx.show(v)}{dec}{when}" + (f": {where}" if where else "")


def render(binary, f, ex: sx.Executor) -> tuple[list[str], dict]:
    """(lines, result) for function f, or ([], {}) when there is nothing computed worth showing."""
    if binary.bitness != 64:
        return [], {}
    regs = WIN_ARGREGS if sx.win64(binary) else ARGREGS
    paths = ex.run(f.lo, f.lo, f.hi)
    done = [p for p in paths if p.end in ("ret", "exit", "tail")]
    if not done:
        return [], {}
    cut = len(paths) >= ex.max_paths or any(p.end in ("cap", "unknown") for p in paths)
    calls: dict[int, dict] = {}
    for p in paths:
        prev = 0
        for c in p.calls:
            if not f.lo <= c.site < f.hi:  # in code moved away from the function: its lines are not shown
                prev = c.n
                continue
            set_here = {fam for _, fam, _, n in p.writes if prev < n <= c.n}
            row = calls.setdefault(c.site, {"name": c.name or (f"sub_{c.target:x}" if c.target else "through a pointer"), "args": {}})
            takes = arity(c.name) if c.name else None
            # a function of this binary: the registers its code reads before writing them are the ones it takes
            reads = argregs.taken(binary, c.target) if takes is None and c.target is not None and c.target not in ex._plt else None
            gap = False
            for k, r in enumerate(regs[:len(c.args)][:takes]):
                # an argument is shown when the code set it since the last call. A register still holding
                # this function's own argument is passed over (it may or may not be one of the callee's);
                # the list stops at the first register that is neither: a leftover of the last call
                if k >= 4:
                    break
                own = c.args[k] is S(r + "0")
                if reads is not None:
                    # set here, it is an argument unless the callee cannot read it (scratch); still this
                    # function's own argument, it is passed on only when the callee is seen to read it. When
                    # the callee may read it but is not seen to (it calls printf), a leftover of the last call
                    # in a lower register says this one is no argument: a caller sets them all
                    sure = argregs.seen(binary, c.target)
                    if k in sure or k in reads and r in set_here and not gap:
                        row["args"].setdefault(k, set()).add(sx.placed(c.args[k], p.later))
                    gap = gap or r not in set_here and not own
                elif r in set_here or takes is not None:  # a known import reads every register it takes
                    row["args"].setdefault(k, set()).add(sx.placed(c.args[k], p.later))
                elif not own:
                    break
            prev = c.n
    lines, result = [], {"calls": [], "returns": [], "buffers": []}
    for site in sorted(calls):
        row = calls[site]
        parts = []
        for k in sorted(row["args"]):
            vals = {v for v, _ in row["args"][k]}
            if len(vals) != 1:
                continue  # it differs between paths: the instruction lines say more than a list would
            v = next(iter(vals))
            text = sx.show(v)
            if v.opaque or len(text) > MAX_VALUE:
                continue
            parts.append(_received(binary, k, regs, v, when=WHEN if any(late for _, late in row["args"][k]) else ""))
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
    # a path that ends in a jump to another function hands the caller that function's result (ret@ the jump):
    # left out, `if (mode == 1) return helper(x); return 0;` read "eax when it returns: 0"
    ends = [sx.placed(sx.trunc(p.ret, 32), p.later) for p in done if p.end in ("ret", "tail") and p.ret is not None]
    rets = [r for r, _ in ends]
    if rets and not cut:
        late = {r for r, when in ends if when}
        shown = list(dict.fromkeys(sx.show(r) + WHEN * (r in late) for r in rets if not r.opaque))
        if all(r is sx.trunc(S("rax0"), 32) for r in rets):
            lines.append("; eax when it returns: untouched on every path (the function returns no value of its own)")
            result["returns"] = ["none"]
        elif shown and len(shown) <= 6 and all(len(sx.show(r)) <= MAX_VALUE for r in rets) and not any(r.opaque for r in rets):
            lines.append("; eax when it returns: " + " | ".join(shown))
            result["returns"] = shown
    if not lines:
        return [], {}
    head = (f"; values computed for function {f.name} [{f.lo:#x}, {f.hi:#x}) by following its paths: rdi0 is rdi on "
            f"entry, [a] is memory at a, ret@0x.. is what the call there returned"
            + ("; not every path was followed" if cut else ""))
    return [head] + lines[:MAX_LINES], result


_AT = re.compile(r"^(?:; B\d+ at )?(0x[0-9a-f]+)\b")
_GOTO = re.compile(r"goto (?:B\d+ at )?(0x[0-9a-f]+)")
_ELSE = re.compile(r"else (?:B\d+ at )?(0x[0-9a-f]+)")
PART_CHARS = 3800  # of one part's record: it shares the prompt with the part's own disassembly
MAX_INTO = 8  # branches from outside a part that are listed


class _Dated(sx.Executor):
    """An executor whose loads say which instruction read them: `[a]@0x..`. Two reads of one address are
    then two values, since a store or a call may lie between them. reads keeps, for each such name, the
    names its address was computed from."""
    dated = True

    def __init__(self, binary):
        super().__init__(binary)
        self.reads: dict[str, set[str]] = {}

    def load(self, s, a, nbytes: int, at: int) -> sx.X:
        v = super().load(s, a, nbytes, at)
        if v.op != "ld":
            return v
        name = f"{'?' if a.opaque else ''}[{sx.show(a)}]@{at:#x}"
        names = a.syms()
        self.reads[name] = set(names).union(*(self.reads[n] for n in names if n in self.reads))
        return S(name, nbytes * 8)


def flow_values(binary, f, blocks: list, starts=(), ways=(), parts_of: dict[int, list[str]] | None = None
                ) -> tuple[dict[int, dict[str, sx.X]], dict[int, str], dict[str, set[str]]]:
    """(registers on arrival, call lines, _Dated.reads) of the 64-bit function f, true on every path through its blocks.
    ways: more addresses of f that control may arrive at from outside (facts.py knows of some that no jump
    shows; f's own start among them when it is not where a call arrives); parts_of, when given, is filled with
    each call line's arguments as (which, value), so that nobody need read them back out of the line (a
    string argument can spell the rest of one).

    values.render follows whole paths, and a long function has more than its caps allow: what the followed
    ones agree on (a total still 0, say) need not hold on the others. Here each block is stepped once from
    what all its predecessors agree on, until nothing changes. A register they differ on is unknown, so a
    value changed in a loop is too. Arrival is given for each address in starts; a call line lists the
    arguments known at that call. Nothing is said when it is not known where a
    jump can land."""
    if binary.bitness != 64 or not blocks:
        return {}, {}, {}
    # a table whose bound was not found may hold more targets than were read, so only proven ones count
    details = binary.jump_table_details()
    tables = set(binary.jump_tables()) | {a for a, t in details.items() if t.kind == "calls" and t.status == "resolved"}
    if any(i.flow == "ijump" and i.addr not in tables for bl in blocks for i in bl.insns):
        return {}, {}, {}
    # code outside the function that jumps into it (a compiler moves unlikely blocks away) brings values not seen here
    foreign = {i.target for insns in binary.sweep().values() for i in insns
               if i.flow in ("jump", "cjump") and i.target is not None and f.lo < i.target < f.hi and not f.lo <= i.addr < f.hi}
    foreign |= {t for a, d in details.items() if not f.lo <= a < f.hi for t in d.targets if f.lo < t < f.hi}
    foreign |= {t for t in ways if f.lo <= t < f.hi}
    ex = _Dated(binary)
    index = {bl.start: bl for bl in blocks}

    def lost(at: int) -> dict[str, sx.X]:
        return {r: S(f"?{r}@{at:#x}") for r in sx.GPR64}

    # a block no jump is seen to reach (an exception handler, a table not read in full) starts unknown
    into = {bl.start: lost(bl.start) for bl in blocks if not bl.pad and not bl.preds}
    into[f.lo] = {r: S(r + "0") for r in sx.GPR64}

    def through(bl, see=None) -> dict[str, sx.X]:
        s = ex.entry_state()
        s.regs = dict(into[bl.start])
        for ins in bl.insns:
            if ins.addr in foreign:
                s.regs, s.mem, s.flags = lost(ins.addr), [], None
            if see is not None:
                see(ins, s)
            if ins.flow in ("jump", "cjump", "ijump", "ret"):
                break
            code = ex.fetch(ins.addr)
            if code is None:
                s.regs, s.mem, s.flags = lost(ins.addr), [], None
            else:
                # in a loop, a value this instruction gave last time round is no longer what its name says
                old = re.compile(rf"@{ins.addr:#x}\b")
                s.regs = {r: S(f"?old {r}@{ins.addr:#x}") if any(old.search(n) for n in v.syms()) else v
                          for r, v in s.regs.items()}
                stores, odd = len(s.stored), len(s.unk)
                ex.step(s, code, f.lo, f.hi, None)
                # a stored value is good until a call or a store through a pointer, which may change any memory
                if ins.flow in ("call", "icall") or len(s.unk) > odd or any(not _stack(a) for _, a, _ in s.stored[stores:]):
                    s.mem = []
        return s.regs

    work = sorted(into, reverse=True)
    while work or (left := [bl.start for bl in blocks if not bl.pad and bl.start not in into]):
        if not work:  # a loop nothing seen here enters: something else does, with values unknown
            into[left[0]] = lost(left[0])
            work.append(left[0])
        bl = index[work.pop()]
        out = through(bl)
        for t in bl.succs:
            old = into.get(t)
            new = dict(out) if old is None else \
                {r: v if v is out[r] else S(f"?{r}@{t:#x}") for r, v in old.items()}
            if old is None or any(new[r] is not old[r] for r in new):
                into[t] = new
                if t not in work:
                    work.append(t)

    arrive: dict[int, dict[str, sx.X]] = {}
    calls: dict[int, str] = {}
    regs = WIN_ARGREGS if sx.win64(binary) else ARGREGS

    def see(ins, s) -> None:
        if ins.addr in starts:
            arrive[ins.addr] = {r: v for r, v in s.regs.items() if v is not S(r + "0") and not v.opaque}
        if ins.flow not in ("call", "icall"):
            return
        name = ex.name(ins.target) if ins.target is not None else ex.indirect(ins.addr)
        takes = arity(name) if name else None
        reads = argregs.taken(binary, ins.target) if takes is None and ins.target is not None and ins.target not in ex._plt else None
        parts, gap = [], False
        for k, r in enumerate(regs[:4][:takes]):
            v = s.regs[r]
            if reads is not None:  # the callee's own code says which registers it takes, as in render
                sure = argregs.seen(binary, ins.target)
                if (k in sure or k in reads and v is not S(r + "0") and not gap) and not v.opaque and len(sx.show(v)) <= MAX_VALUE:
                    parts.append(_received(binary, k, regs, v, ex.reads))
                gap = gap or v.opaque
                continue
            if takes is None and v.opaque:
                break  # a leftover of the last call, or a value that differs between paths: no telling which
            if v.opaque or len(sx.show(v)) > MAX_VALUE or (takes is None and v is S(r + "0")):
                continue
            parts.append(_received(binary, k, regs, v, ex.reads))
            if parts_of is not None:
                parts_of.setdefault(ins.addr, []).append((k, v))
        if parts:
            calls[ins.addr] = f"{ins.addr:#x}: call {name or 'through a pointer'}  ; {{{'; '.join(parts)}}}"

    for bl in blocks:
        if bl.start in into and not bl.pad:
            through(bl, see)
    return arrive, calls, ex.reads


def part_lines(binary, f, lo: int, hi: int, cfg_lines: list[str], arrive: dict[str, sx.X],
               calls: dict[int, str], reads: dict[str, set[str]]) -> list[str]:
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
            if m and ": call " in ln:  # with the values it receives; a bare call only repeats the disassembly
                if int(m[1], 16) in calls:
                    body.append(calls[int(m[1], 16)])
                elif " after loading " in ln or "(does not return)" in ln:
                    body.append(ln)
            elif not ln.startswith("; falls through"):  # the next block's "from" says it
                body.append(ln)
        elif m and any(inside(x[1]) for x in (_GOTO.search(ln), _ELSE.search(ln)) if x):
            into.append(ln)
    out = []
    if into:
        out.append("; branches elsewhere in the function that lead into this part:")
        out += into[:MAX_INTO]
    regs = []
    for r, v in sorted(arrive.items()):
        text = sx.show(v)
        if r in ("rsp", "rbp") or v.opaque or len(text) > MAX_VALUE:
            continue
        where = origin(binary, v, WIN_ARGREGS if sx.win64(binary) else ARGREGS, reads)
        regs.append(f"{r} = {text}" + (f" ({where})" if where else ""))
    if regs:
        out.append("; whenever the first instruction of this part is reached: " + "; ".join(regs[:8]))
    if body:
        out.append("; its blocks and branches, and the values its calls receive:")
        out += body
    if not out:
        return []
    head = (f"; computed for the part [{lo:#x}, {hi:#x}) of function {f.name} from every way through it: rdi0 is rdi "
            "when the function was entered, [a]@0x.. is what the instruction there read from memory at a, ret@0x.. is what the call there returned")
    kept, room = [head], PART_CHARS - len(head)
    for ln in out:
        room -= len(ln) + 1
        if room < 0:
            kept.append("; (more was computed than fits here)")
            break
        kept.append(ln)
    return kept
