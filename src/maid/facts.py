"""Facts the writer picks instead of writing (`--claims picked`, experimental, off).

On unread real tools about seven in ten of the 9B's claims are true, and half of the false ones are of
kinds code can decide: a condition read backwards or put on the wrong branch, a call given the wrong
argument, a return value (31 of 63 false claims in the two blind tests of the default, docs/ACCURACY.md).
The computed values in the prompt did not change that: the model read past them (+1 point). So for these
kinds the model no longer writes the sentence. Code lists what it computed about the function, one line
per call or returned value:

    0x5cc4: call sub_4328  ; {1st rdi = "newStringList"}  ; only when (rax == 0) at 0x5cb8, where rax is what malloc@plt returned at 0x5cb0

and the model's step may name lines by their address. Code then writes the claim from the line's own
parts, so a picked claim says what was computed and nothing else. What the model adds is the choice.

Every part is something code derived:

- "only when (c) at X": on every path from the function's entry to the line, the compare at X came out c
  (its branch edge dominates the block; cfg.py reads c off the compare). X is the compare, not the jump:
  c is about the values there. Nothing is said unless the decoder shows that the compare writes every flag
  the jump reads and nothing between them touches one, nor when the function has a way in or a jump whose
  targets are not all known.
- "where r is ...": what the compared register holds, from stepping that one block alone up to the compare.
- the arguments: what values.flow_values finds on every path, for a call whose argument count is known.
- "returns K": the constant in rax when the block's path reaches a return with it untouched. Only a value
  below 2^31, which reads the same as an int and as a 64-bit result.
"""

from __future__ import annotations

import bisect
import re
import struct
from dataclasses import dataclass

from . import cfg, symex as sx, values
from .binary import escape
from .glosses import arity
from .symex import S

MAX_FACTS = 24  # of one part's list (twice that for a whole function): the lines share the prompt with the code
MAX_ARG = 100  # characters of one argument in a claim
MAX_BLOCK = 400  # instructions of a block that is stepped on its own: a longer one is left unread
MAX_CLAIM = 380  # the validator takes 400
MAX_STR = 60  # characters of a string argument that a line quotes
_NEG = {"==": "!=", "!=": "==", "<": ">=", ">=": "<", "<=": ">", ">": "<=", "<u": ">=u", ">=u": "<u",
        "<=u": ">u", ">u": "<=u", "<0": ">=0", ">=0": "<0"}
_REP = {"==": "je", "!=": "jne", "<": "jl", ">=": "jge", "<=": "jle", ">": "jg", "<u": "jb", ">=u": "jae",
        "<=u": "jbe", ">u": "ja", "<0": "js", ">=0": "jns"}
_SUB = {"rax": ("rax", "eax", "ax", "al"), "rcx": ("rcx", "ecx", "cx", "cl"), "rdx": ("rdx", "edx", "dx", "dl"),
        "rbx": ("rbx", "ebx", "bx", "bl"), "rsi": ("rsi", "esi", "si", "sil"), "rdi": ("rdi", "edi", "di", "dil"),
        "rbp": ("rbp", "ebp", "bp", "bpl"),
        **{f"r{n}": (f"r{n}", f"r{n}d", f"r{n}w", f"r{n}b") for n in range(8, 16)}}
_FAMILY = {sub: fam for fam, subs in _SUB.items() for sub in subs}
_READ = frozenset({"cmp", "test", "sub", "and", "or", "xor", "add", "inc", "dec", "neg"})  # cfg.condition words these
_UNLINKED = ("ET_REL", "MH_OBJECT", "COFF_OBJ")
_PART = re.compile(r"^(1st|2nd|3rd|4th) (\w+) = (.*?)(?:: (a constant.*|this function's own \w+ argument, passed on|"
                   r"from .*|not from its arguments|a buffer in this function's stack frame))?$")


@dataclass(frozen=True)
class Fact:
    addr: int  # the call, or the last instruction of the block that sets the returned value
    line: str  # what the writer is shown and the claim cites
    claim: str  # the sentence stated when the writer picks the line


class _Jcc:
    def __init__(self, mnemonic: str):
        self.mnemonic = mnemonic


def _idoms(blocks: list, entry: int, ways_in: tuple[int, ...] = ()) -> dict[int, int | None]:
    """Immediate dominators. Blocks no jump is seen to reach are roots too, and so are the blocks in ways_in
    (code outside the function jumps there): what leads into them is not known, so nothing in the function
    may be said to guard them."""
    index = {bl.start: bl for bl in blocks if not bl.pad}
    roots = [entry] + [a for a, bl in index.items() if a != entry and (not bl.preds or a in ways_in)]
    order, seen, stack = [], set(), [(r, iter(())) for r in ()]
    for r in roots:  # reverse postorder from a virtual root over all roots
        if r in seen:
            continue
        seen.add(r)
        stack = [(r, iter(index[r].succs))]
        while stack:
            node, it = stack[-1]
            nxt = next((s for s in it if s in index and s not in seen), None)
            if nxt is None:
                order.append(node)
                stack.pop()
            else:
                seen.add(nxt)
                stack.append((nxt, iter(index[nxt].succs)))
    order.reverse()
    rank = {a: k for k, a in enumerate(order)}
    idom: dict[int, int | None] = {r: None for r in roots}

    def meet(a: int | None, b: int | None) -> int | None:
        while a != b:
            if a is None or b is None:
                return None  # the virtual root
            while a is not None and b is not None and rank[a] > rank[b]:
                a = idom[a]
            while a is not None and b is not None and rank[b] > rank[a]:
                b = idom[b]
        return a

    changed = True
    while changed:
        changed = False
        for a in order:
            if a in roots:
                continue
            preds = [p for p in index[a].preds if p in idom and p in rank]
            if not preds:
                continue
            new: int | None = preds[0]
            for p in preds[1:]:
                new = meet(new, p)
            if a not in idom or idom[a] != new:
                idom[a] = new
                changed = True
    return idom


def _taken(binary) -> list[int]:
    """Code addresses that something holds without jumping there, sorted, once per binary: what a call names,
    what a `lea` loads, what a relocation points at and, in an image linked at an address it can run at, what
    any instruction holds as a number and what a pointer-sized word of the data holds. (An image linked at
    zero is moved when it is loaded, so an address it stores has a relocation; there 0x2000 is a number.) A
    call or an indirect jump may arrive at any of them, so one that lies inside a function is a way into it
    that its branches do not show. A number that only looks like an address costs the facts of one block,
    never a false one."""
    out = getattr(binary, "_facts_taken", None)
    if out is None:
        spans = sorted((s.addr, s.end) for s in binary.exec_sections)
        low, high = (spans[0][0], spans[-1][1]) if spans else (0, 0)
        fixed = low >= 0x10000
        got = {a for a in binary.reloc_targets if low <= a < high}
        for insns in binary.sweep().values():
            for i in insns:
                if i.flow == "call":
                    if i.target is not None and i.target != i.end:  # (call-next-instruction reads the PC)
                        got.add(i.target)
                elif i.mnemonic == "lea" or fixed:
                    got.update(r for r in i.refs if low <= r < high)
        if fixed and binary.bitness == 64:
            # the entries of a switch table that was read in full are the switch's own edges, not ways in
            own = {t.table + 8 * k: x for t in binary.jump_table_details().values()
                   if t.kind == "switch" and t.status == "resolved" for k, x in enumerate(t.targets)}
            for s in binary.sections:
                if s.exec or s.nobits:
                    continue
                start = -(-s.addr // 8) * 8  # pointers sit at addresses that are multiples of 8, wherever the section starts
                buf = binary.read(start, max(0, s.end - start))
                for (v,), at in zip(struct.iter_unpack("<Q", buf[:len(buf) - len(buf) % 8]), range(start, s.end, 8)):
                    if low <= v < high and own.get(at) != v:
                        got.add(v)
        out = binary._facts_taken = sorted(a for a in got if any(lo <= a < hi for lo, hi in spans))
    return out


def _ways_in(binary, f, blocks: list) -> set[int] | None:
    """Addresses inside f that code outside it jumps to or that something holds (_taken); None when f holds an
    indirect jump whose targets are not all known (a table without a proven bound may hold more). The tests
    values.flow_values makes before it says anything about every path, and one more: an address taken."""
    details = binary.jump_table_details()
    tables = set(binary.jump_tables()) | {a for a, t in details.items() if t.kind == "calls" and t.status == "resolved"}
    if any(i.flow == "ijump" and i.addr not in tables for bl in blocks for i in bl.insns):
        return None
    jumps = getattr(binary, "_facts_jumps", None)  # every direct jump as (target, from), sorted: once per binary
    if jumps is None:
        jumps = binary._facts_jumps = sorted((i.target, i.addr) for insns in binary.sweep().values() for i in insns
                                             if i.flow in ("jump", "cjump") and i.target is not None)
    k = bisect.bisect_right(jumps, (f.lo, float("inf")))
    out = set()
    while k < len(jumps) and jumps[k][0] < f.hi:
        if not f.lo <= jumps[k][1] < f.hi:
            out.add(jumps[k][0])
        k += 1
    taken = _taken(binary)
    out.update(taken[bisect.bisect_right(taken, f.lo):bisect.bisect_left(taken, f.hi)])
    return out | {t for a, d in details.items() if not f.lo <= a < f.hi for t in d.targets if f.lo < t < f.hi}


def _dominates(idom: dict[int, int | None], a: int, b: int | None) -> bool:
    while b is not None:
        if b == a:
            return True
        b = idom.get(b)
    return False


def _local(ex: sx.Executor, bl, lo: int, hi: int, entry: bool, upto: int | None = None):
    """The block stepped on its own: its registers and flags before the instruction that ends it, or right
    after the instruction at upto. A register it does not set keeps a name of its own (`rax in`), or the
    function's entry value in the entry block."""
    if len(bl.insns) > MAX_BLOCK:
        return None
    s = ex.entry_state()
    if not entry:
        s.regs = {r: S(f"{r} in") for r in sx.GPR64}
    frame = {S("rsp0" if entry else "rsp in"): 1}
    for ins in bl.insns:
        if ins.flow in ("jump", "cjump", "ijump", "ret") or (upto is not None and ins.addr > upto):
            break
        code = ex.fetch(ins.addr)
        if code is None:
            return None
        stores, odd = len(s.stored), len(s.unk)
        try:
            if ex.step(s, code, lo, hi, None) is not None and ins.flow not in ("call", "icall"):
                return None
        except Exception:  # noqa: BLE001 - an instruction the executor does not model: nothing is said
            return None
        # what the block stored is known until a call, an instruction not modelled or a store through a pointer,
        # each of which may change any memory (values.flow_values has the same rule)
        if ins.flow in ("call", "icall") or len(s.unk) > odd or \
                any(sx._lin_parts(a)[1] != frame for _, a, _ in s.stored[stores:]):
            s.mem = []
    return s


def _held(v: sx.X, entry: bool, names: dict[int, str], regs: tuple[str, ...] = values.ARGREGS) -> str:
    """What a compared value is, in words, when the block alone shows it; "" otherwise."""
    if v is None or v.const is not None:
        return ""
    syms = v.syms()
    text = sx.show(v)
    if len(syms) != 1:
        return ""
    name = next(iter(syms))
    # the value itself, or its low bits (`trunc32(ret@0x1222)`, `edi0` for rdi0): not something computed from it
    if not (text == name or re.fullmatch(r"\w+\(" + re.escape(name) + r"\)", text)
            or (text.endswith("0") and _FAMILY.get(text[:-1]) == name[:-1])):
        return ""
    if name.startswith("ret@"):
        at = int(name[4:], 16)
        return f"what {names.get(at) or 'the call'} returned at {at:#x}"
    if entry and name.endswith("0") and name[:-1] in regs:
        return f"this function's {values.ORD[regs.index(name[:-1])]} argument"
    return ""


def _callers(binary) -> dict[int, list[int]]:
    """Direct call sites by the function they call, once per binary."""
    out = getattr(binary, "_facts_callers", None)
    if out is None:
        out = {}
        for insns in binary.sweep().values():
            for i in insns:
                if i.flow == "call" and i.target is not None:
                    out.setdefault(i.target, []).append(i.addr)
        binary._facts_callers = out
    return out


def value_used(binary, ex: sx.Executor, f, reach: int = 12) -> bool:
    """Does some direct caller of f read what it returned? A function no caller is seen to read a value from
    may return none: eax at its return is then a leftover, and "returns 5" would be false of it."""
    for site in _callers(binary).get(f.lo, [])[:24]:
        ret = f"ret@{site:#x}"
        s = ex.entry_state()
        s.regs = {r: S(f"{r} in") for r in sx.GPR64}
        s.regs["rax"] = S(ret)
        code = ex.fetch(site)
        pc = code.next_ip if code is not None else None
        for _ in range(reach):
            code = ex.fetch(pc) if pc is not None else None
            if code is None:
                break
            before = len(s.stored), len(s.derefs)
            try:
                res = ex.step(s, code, pc, pc + 1, None)
            except Exception:  # noqa: BLE001 - an instruction the executor does not model
                break
            # the flags' result, not their operands: `xor eax, eax` reads eax only to clear it
            seen = [v for r, v in s.regs.items() if r != "rax"] + [x for x in (s.flags or ())[-1:] if isinstance(x, sx.X)]
            seen += [x for row in s.stored[before[0]:] for x in row[1:]] + [row[1] for row in s.derefs[before[1]:]]
            if any(ret in v.syms() for v in seen):
                return True
            if res is not None or ret not in s.regs["rax"].syms():
                break  # a branch, a call or a return ends the look; so does eax overwritten
            pc = code.next_ip
    return False


def _string(binary, addr: int) -> str | None:
    """The C string at addr as a line quotes it: its bytes up to the NUL, escaped as strings are everywhere
    else, so a trailing line break is part of it. One longer than MAX_STR is "a string that starts with"."""
    run = binary.string_at(addr)
    sec = binary.section_for(addr) if run else None
    # only bytes the program cannot change are what the callee gets: a string in writable data may have been
    # rewritten by the time of the call
    if not run or sec is None or sec.nobits or "w" in (sec.flags or "").lower():
        return None
    buf = binary.read(addr, 4 * MAX_STR)
    end = buf.find(b"\0")
    try:
        text = buf[:end].decode("utf-8") if end >= 0 else None
    except UnicodeDecodeError:
        text = None
    if text is None or not text.startswith(run[:len(text)]) or len(text) < len(run):
        text, whole = run, False  # not a NUL-ended byte string here (UTF-16, or cut by the section): what the run shows
    else:
        whole = True
    if whole and len(text) <= MAX_STR:
        return f'the string "{escape(text)}"'
    return f'a string that starts with "{escape(text[:MAX_STR])}"'


def _parts(braces: str) -> list[str]:
    """The arguments of a values call line. A string may hold "; " itself, so the split is on the next
    argument's own start."""
    return re.split(r"; (?=(?:1st|2nd|3rd|4th|5th|6th) \w+ = )", braces)


def _arg_words(binary, part: str, names: dict[int, str], shown: dict[int, str] | None = None) -> tuple[str, str | None]:
    """One argument of a values call line: (the part as the fact's line shows it, what the claim says of it
    or None when it is not worth a sentence). names: call site -> callee, as the evidence spells it;
    shown: the same as a claim spells it."""
    part = part.strip()
    m = _PART.match(part)
    if not m or not m[4]:
        return part, None
    nth, value, where = m[1], m[3], m[4]
    if where.startswith("a constant"):
        if ', the string "' in where:  # read again here: the values line cuts it at 40 characters, unescaped
            what = _string(binary, int(value, 16)) if re.fullmatch(r"0x[0-9a-f]+", value) else None
            if what is None:
                return f"{nth} {m[2]} = {value}: a constant", None
            part = f"{nth} {m[2]} = {value}: a constant, {what}"
        else:
            what = re.sub(r"^(0x[0-9a-f]+) = (\d+)$", r"\1 (\2)", value)
    elif where.endswith("argument, passed on"):
        what = where.removesuffix(", passed on")
    elif where == "a buffer in this function's stack frame":
        what = where
    elif where.startswith("from the result of the call at ") and re.fullmatch(r"ret@0x[0-9a-f]+", value):
        at = int(value[4:], 16)
        what = f"what {(shown or names).get(at) or 'the call'} returned at {at:#x}"
        if names.get(at):  # the line names the callee too: a claim's names must be in what it cites
            part = f"{nth} {m[2]} = {value}: what {names[at]} returned at {at:#x}"
    else:
        return part, None
    return part, (f"{what} as {nth} argument" if len(what) <= MAX_ARG else None)


def _words(cond: str) -> str:
    """A cfg.py condition as a claim says it: `a <u b` is an unsigned compare."""
    out = re.sub(r" (<|<=|>|>=)u ", r" \1 ", cond)
    return out + " (unsigned)" if out != cond else cond


def build(binary, f, names, call_lines: dict[int, str] | None = None) -> list[Fact]:
    """Every fact of function f, in address order. names(addr) -> the name of a call target, or None.
    call_lines: values.flow_values' call lines for f, when the caller has them (they cost the most here)."""
    if binary.bitness != 64 or getattr(binary, "file_type", "") in _UNLINKED:
        return []  # (in an unlinked file an address is a relocation against a symbol, which _taken does not read)
    lo, hi = f.lo, f.hi
    blocks = [bl for bl in cfg.build(binary, f.lo, f.hi, names, None) if not bl.pad]
    if not blocks or blocks[0].start != f.lo:
        return []
    index = {bl.start: bl for bl in blocks}
    ways = _ways_in(binary, f, blocks)
    if ways is None:
        return []  # a jump whose targets are not all known: any block may have a way in that is not seen
    # a block that code outside the function jumps into: nothing guards it, and its own compare may be skipped
    opened = {bl.start for bl in blocks if any(bl.start <= t < bl.insns[-1].end for t in ways)}
    idom = _idoms(blocks, f.lo, tuple(opened))
    ex = sx.Executor(binary)
    regs = values.WIN_ARGREGS if sx.win64(binary) else values.ARGREGS
    from .heuristic import _fmt_name  # a claim writes `name` for a function the file names, as the rules do
    fn = _fmt_name(f.name)
    call_name: dict[int, str] = {}
    for bl in blocks:
        for ins in bl.insns:
            if ins.flow not in ("call", "icall"):
                continue
            n = names(ins.target) if ins.target is not None else None
            if n is None and ins.flow == "icall":
                from . import callees
                c = callees.at(binary, ins.addr)
                n = c.name if c is not None else None
            if n is None and ins.target is not None:
                n = f"sub_{ins.target:x}"
            if n:
                call_name[ins.addr] = n
    local: dict[tuple[int, int | None], object] = {}

    def first(bl) -> bool:
        """Is this the entry block, reached only by the call: its registers are then the function's own."""
        return bl.start == f.lo and not bl.preds and bl.start not in opened

    def stepped(bl, upto: int | None = None):
        if (bl.start, upto) not in local:
            local[bl.start, upto] = _local(ex, bl, f.lo, f.hi, first(bl), upto)
        return local[bl.start, upto]

    def setter_of(bl):
        """The one instruction whose flags the block's closing jump tests, or None. The decoder says which
        flags each instruction writes: the nearest one before the jump that touches a flag the jump reads must
        define all of them (`cmp a, b; shr c, 1; je` tests the shift, and `bt` leaves ZF alone)."""
        jump = ex.fetch(bl.insns[-1].addr)
        need = jump.rflags_read if jump is not None else 0
        if not need:
            return None
        for ins in reversed(bl.insns[:-1]):
            code = ex.fetch(ins.addr)
            if code is None or ins.flow in ("call", "icall"):
                return None  # flags do not survive a call
            if code.rflags_modified & need:
                defined = code.rflags_written | code.rflags_cleared | code.rflags_set
                return ins if defined & need == need and ins.mnemonic in _READ else None
        return None

    setters: dict[int, object] = {}

    def edge(bl) -> dict[int, tuple[int, str]] | None:
        """For a block ending in a two-way branch: successor -> (the compare's address, its outcome that leads there)."""
        last = bl.insns[-1]
        if last.flow != "cjump" or len(bl.succs) != 2 or last.target not in bl.succs or bl.start in opened:
            return None
        if any(cfg._chk_fail_block(blocks, s, names) is not None for s in bl.succs):
            return None  # the stack protector's check, not program logic
        op = cfg.JCC.get(last.mnemonic)
        setter = setter_of(bl) if op is not None else None
        if setter is None or (setter.mnemonic == "cmp" and op in ("<0", ">=0")):  # the sign of a difference that may wrap
            return None
        other = next(s for s in bl.succs if s != last.target)
        taken = cfg.condition(setter, last)
        fall = cfg.condition(setter, _Jcc(_REP[_NEG[op]]))
        if any(w in c for c in (taken, fall) for w in (" taken", " after ", "canary")):
            return None
        setters[bl.start] = setter
        return {last.target: (setter.addr, taken), other: (setter.addr, fall)}

    edges = {bl.start: edge(bl) for bl in blocks}
    notes: dict[int, str] = {}

    def where(start: int) -> str:
        """", where r is ..." for the compare that closes the block at start, when the block alone shows it."""
        if start not in notes:
            notes[start] = ""
            bl, setter = index[start], setters[start]
            ops = [cfg._strip_size(o) for o in cfg._split_operands(setter.text)]
            s = stepped(bl, setter.addr) if ops and ops[0] in _FAMILY and setter.mnemonic in ("cmp", "test") else None
            if s is not None and s.flags is not None:
                held = _held(s.flags[1], first(bl), call_name, regs)
                if held:
                    notes[start] = f", where {ops[0]} is {held}"
        return notes[start]

    shown = {at: _fmt_name(n) for at, n in call_name.items()}  # the names as a claim writes them

    def in_claim(text: str) -> str:
        """A line's note in a claim's spelling: `what NAME returned at 0x..` with the claim's form of NAME."""
        return re.sub(r"what (\S+) returned at (0x[0-9a-f]+)",
                      lambda m: f"what {shown.get(int(m[2], 16), m[1])} returned at {m[2]}", text)

    def guard(start: int, direct: bool = False) -> tuple[int, str, str] | None:
        """(branch address, condition, where-note) of the nearest branch edge every path to the block takes.
        direct: only the edge that enters the block itself."""
        node: int | None = start
        for _ in range(64):
            if node is None:
                break
            preds = index[node].preds
            outside = [p for p in preds if not _dominates(idom, node, p)]  # the others are loops back to it
            if node == f.lo or node in opened:
                break  # a way into the function: nothing in it comes first
            if len(outside) == 1:
                e = edges.get(outside[0])
                if e and node in e:
                    return e[node][0], e[node][1], where(outside[0])
            if direct:
                break
            node = idom.get(node)
        return None

    if call_lines is None:
        try:
            _, call_lines, _ = values.flow_values(binary, f, blocks)
        except Exception:  # noqa: BLE001 - optional: the facts go on without the arguments
            call_lines = {}

    def keeps_eax(bl) -> bool:
        s = stepped(bl)
        return s is not None and s.regs["rax"] is S("rax0" if first(bl) else "rax in")

    def to_return(start: int, depth: int = 0) -> int | None:
        """The return a block's path reaches with eax untouched (through the canary check), or None."""
        bl = index.get(start)
        if bl is None or depth > 3 or len(bl.insns) > 16 or not keeps_eax(bl):
            return None
        last = bl.insns[-1]
        if last.flow == "ret":
            return last.addr
        nxt = [s for s in bl.succs if cfg._chk_fail_block(blocks, s, names) is None]
        return to_return(nxt[0], depth + 1) if len(nxt) == 1 else None

    def said(g) -> tuple[str, str]:
        note = g[2]
        return (f"({g[1]}) at {g[0]:#x}{note}",
                f"{_words(g[1])} at {g[0]:#x}" + (f" ({in_claim(note[8:])})" if note else ""))

    out: list[Fact] = []
    used: bool | None = None  # does a caller read this function's return value: looked up when first needed
    for bl in blocks:
        last = bl.insns[-1]
        if last.addr < lo or bl.start >= hi:
            continue
        g = guard(bl.start)
        for ins in bl.insns:
            if ins.flow not in ("call", "icall") or not lo <= ins.addr < hi:
                continue
            name = call_name.get(ins.addr)
            if not name or name.split("@")[0].lstrip("_") == "stack_chk_fail":
                continue
            braces, words = "", []
            m = re.search(r"\{(.*)\}$", call_lines.get(ins.addr, ""))
            if m and arity(name.split("@")[0]) is not None:  # how many it takes is known: none is a leftover
                read = [_arg_words(binary, p, call_name, shown) for p in _parts(m[1])]
                braces = "; ".join(p for p, _ in read)
                words = [w for _, w in read if w]
            if not g and not words:
                continue  # "calls X at A" alone is a fact the rules already state
            line = f"{ins.addr:#x}: call {name}" + (f"  ; {{{braces}}}" if braces else "")
            claim = f"{fn} calls {shown[ins.addr]} at {ins.addr:#x}"
            if g:
                line += "  ; only when " + said(g)[0]
                claim += " only when " + said(g)[1]
            tail = (("; it passes " if g else ", passing ") + ", ".join(words[:3])) if words else ""
            if len(claim) + len(tail) + 1 > MAX_CLAIM:
                tail = ""
            if len(claim) < MAX_CLAIM and (g or tail):
                out.append(Fact(ins.addr, line, claim + tail + "."))
        # a constant the block leaves in eax on its way to a return: stated when one branch outcome leads to it
        if not lo <= last.addr < hi:
            continue
        outs = []  # (outcome that leads here, the return reached)
        if last.flow == "cjump" and edges.get(bl.start):
            outs = [(e, to_return(succ)) for succ, e in edges[bl.start].items()]
            outs = [((at, cond, where(bl.start)), ret) for (at, cond), ret in outs if ret is not None]
        elif last.flow == "ret" or len(bl.succs) == 1:
            d = guard(bl.start, direct=True)
            ret = last.addr if last.flow == "ret" else to_return(bl.succs[0])
            if d and ret is not None and not any(i.flow in ("call", "icall") for i in bl.insns[-1:]):
                outs = [(d, ret)]
        if not outs:
            continue
        if used is None:
            used = value_used(binary, ex, f)
        if not used:
            continue
        s = stepped(bl)
        v = s.regs["rax"] if s is not None else None
        # all of rax, and small: 0x100000001 is 1 as an int, and 0xffffffff is -1 or 4294967295 by the type
        if v is None or v.const is None or not 0 <= v.const < 1 << 31:
            continue
        k = sx.show(v)
        for w, ret in outs[:1]:
            out.append(Fact(last.addr, f"{last.addr:#x}: returns {k} (rax when the return at {ret:#x} is reached)"
                            f"  ; when {said(w)[0]}",
                            f"{fn} returns {k} when {said(w)[1]}, through the return at {ret:#x}."))
    out.sort(key=lambda x: x.addr)
    seen: set[int] = set()
    uniq = [x for x in out if not (x.addr in seen or seen.add(x.addr))]
    return uniq


def within(facts: list[Fact], f, lo: int, hi: int) -> list[Fact]:
    """The facts shown for [lo, hi): a part of f, or all of it."""
    return [x for x in facts if lo <= x.addr < hi][:2 * MAX_FACTS if (lo, hi) == (f.lo, f.hi) else MAX_FACTS]


def render(f, facts: list[Fact], lo: int, hi: int) -> list[str]:
    """The record the writer is shown: a head line, then one line per fact."""
    if not facts:
        return []
    return [f"; facts computed for {f.name} [{lo:#x}, {hi:#x}), each true on every path through the function: a call "
            "with the values it receives and the branch outcome every path to it takes, or a constant returned "
            "and the outcome that leads to it"] + [x.line for x in facts]
