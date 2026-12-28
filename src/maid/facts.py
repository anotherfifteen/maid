"""Facts the writer picks instead of writing (`--claims picked`, experimental, off).

On unread real tools about seven in ten of the 9B's claims are true, and half of the false ones are of
kinds code can decide: a condition read backwards or put on the wrong branch, a call given the wrong
argument, a return value (31 of 63 false claims in the two blind tests of the default, docs/ACCURACY.md).
The computed values in the prompt did not change that: the model read past them (+1 point). So for these
kinds the model no longer writes the sentence. Code lists what it computed about the function, one line
per call or returned value:

    0x5cc4: call sub_4328  ; {1st rdi = "newStringList"}  ; only when (rax == 0) at 0x5cb8, where rax is what malloc@plt returned at 0x5cb0

and the model is asked once, before it writes, which lines to state, by their address (agent.PICK_ASK).
Code then writes the claim from the line's own parts, so a picked claim says what was computed and nothing
else. What the model adds is the choice.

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
import hashlib
import re
import struct
from dataclasses import dataclass

from . import cfg, symex as sx, unwind, values
from .binary import escape
from .evidence import canon
from .glosses import arity
from .symex import S

VERSION = "1"  # of what build() states. A record of another version does not give its claims the mark (verify.picked)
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
_TRAPS = frozenset({"ud2", "ud1", "ud0", "int3", "int1", "int", "into", "hlt"})  # control does not go on from these
_SIGNED = ("<", ">=", "<=", ">")
_WIDTH = {sub: w for subs in _SUB.values() for sub, w in zip(subs, (64, 32, 16, 8))} | \
    {"ah": 8, "bh": 8, "ch": 8, "dh": 8, "rsp": 64, "esp": 32, "sp": 16, "spl": 8}
_SIZED = {"qword ptr ": 64, "dword ptr ": 32, "word ptr ": 16, "byte ptr ": 8}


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
    """Addresses of f at which control arrives other than from f's own branches: what code outside it jumps
    to, what something holds (_taken), where an exception lands (unwind.py) and what follows a trap in its
    block. None when they are not all known: f holds an indirect jump whose targets are not all known (a
    table without a proven bound may hold more), or an exception table that covers f was not read. The
    tests values.flow_values makes before it says anything about every path, and more.

    The function's own start is among them when it is not where a call arrives: an exception lands there,
    or code outside jumps there and nothing calls it or holds its address (the part of a function that its
    compiler moved away; its registers hold what the jumping code left, not arguments). A jump to a start
    that is also called is a tail call, which passes arguments as a call does."""
    details = binary.jump_table_details()
    tables = set(binary.jump_tables()) | {a for a, t in details.items() if t.kind == "calls" and t.status == "resolved"}
    if any(i.flow == "ijump" and i.addr not in tables for bl in blocks for i in bl.insns):
        return None
    pads = unwind.landing(binary).within(f.lo, f.hi)
    if pads is None:
        return None
    jumps = getattr(binary, "_facts_jumps", None)  # every direct jump as (target, from), sorted: once per binary
    if jumps is None:
        jumps = binary._facts_jumps = sorted((i.target, i.addr) for insns in binary.sweep().values() for i in insns
                                             if i.flow in ("jump", "cjump") and i.target is not None)
    k = bisect.bisect_left(jumps, (f.lo, -1))
    out = set()
    while k < len(jumps) and jumps[k][0] < f.hi:
        if not f.lo <= jumps[k][1] < f.hi:
            out.add(jumps[k][0])
        k += 1
    out |= {t for a, d in details.items() if not f.lo <= a < f.hi for t in d.targets if f.lo <= t < f.hi}
    taken = _taken(binary)
    k = bisect.bisect_left(taken, f.lo)
    called = (k < len(taken) and taken[k] == f.lo) or f.lo == binary.entry or \
        binary.symbols.get(f.lo, ("",))[0] in binary.exports
    if called:
        out.discard(f.lo)
    out.update(pads)
    out.update(taken[bisect.bisect_right(taken, f.lo):bisect.bisect_left(taken, f.hi)])
    out.update(b.addr for bl in blocks for a, b in zip(bl.insns, bl.insns[1:]) if a.mnemonic in _TRAPS)
    return out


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


def _arg_words(binary, k: int, v: sx.X, regs: tuple[str, ...], names: dict[int, str],
               shown: dict[int, str] | None = None) -> tuple[str, str | None]:
    """One argument a call receives: (the part as the fact's line shows it, what the claim says of it or
    None when it is not worth a sentence). It is read from the value v itself, never from the text of a
    values line: that text can quote a string of the file, and a string can spell anything a line can. A
    value nothing is claimed of is shown bare, without the words values.py has for where it comes from.
    names: call site -> callee, as the evidence spells it; shown: the same as a claim spells it."""
    nth = values.ORD[k]
    head = f"{nth} {regs[k]} = {sx.show(v)}"
    if v.const is not None:
        if v.const >= 0x1000 and binary.string_at(v.const):  # (values.origin's own test for "the string")
            what = _string(binary, v.const)
            if what is None:
                return f"{head}: a constant", None
            part = f"{head}: a constant, {what}"
        else:
            small = 9 < v.const < 0x1000
            part = head + (f" = {v.const}" if small else "") + ": a constant"
            what = sx.show(v) + (f" ({v.const})" if small else "")
    elif values._stack(v):
        what = "a buffer in this function's stack frame"
        part = f"{head}: {what}"
    elif any(v is S(r + "0") for r in regs):
        what = f"this function's own {values.ORD[next(j for j, r in enumerate(regs) if v is S(r + '0'))]} argument"
        part = f"{head}: {what}, passed on"
    elif re.fullmatch(r"ret@0x[0-9a-f]+", sx.show(v)):
        at = int(sx.show(v)[4:], 16)
        what = f"what {(shown or names).get(at) or 'the call'} returned at {at:#x}"
        # the line names the callee too: a claim's names must be in what it cites
        part = f"{head}: " + (f"what {names[at]} returned at {at:#x}" if names.get(at) else f"from the result of the call at {at:#x}")
    else:
        return head, None
    return part, (f"{what} as {nth} argument" if len(what) <= MAX_ARG else None)


def _signed(cond: str, setter) -> str | None:
    """A signed compare against a number, with the number written as the compare reads it: `cmp edi, -5; jl`
    is `edi < -0x5`, where the instruction's text has 0xfffffffb. None when the width is not known."""
    m = re.fullmatch(r"(.+) (<|>=|<=|>) (0x[0-9a-f]+|\d+)", cond)
    if not m or setter.mnemonic != "cmp":
        return cond
    first = cfg._split_operands(setter.text)[0]
    width = next((w for p, w in _SIZED.items() if first.startswith(p)), _WIDTH.get(first))
    if width is None:
        return None
    n = int(m[3], 0)
    if n >> width:
        return None
    return f"{m[1]} {m[2]} -{(1 << width) - n:#x}" if n >> (width - 1) else cond


def _words(cond: str) -> str:
    """A cfg.py condition as a claim says it: `a <u b` is an unsigned compare."""
    out = re.sub(r" (<|<=|>|>=)u ", r" \1 ", cond)
    return out + " (unsigned)" if out != cond else cond


def build(binary, f, names) -> list[Fact]:
    """Every fact of function f, in address order. names(addr) -> the name of a call target, or None."""
    if binary.bitness != 64 or getattr(binary, "file_type", "") in _UNLINKED:
        return []  # (in an unlinked file an address is a relocation against a symbol, which _taken does not read)
    lo, hi = f.lo, f.hi
    every = cfg.build(binary, f.lo, f.hi, names, None)
    blocks = [bl for bl in every if not bl.pad]
    if not blocks or blocks[0].start != f.lo:
        return []
    index = {bl.start: bl for bl in blocks}
    ways = _ways_in(binary, f, blocks)
    if ways is None:
        return []  # a way in that is not seen may lead to any block
    # control that arrives in filler runs on into the block after it; anywhere else it must arrive at the start
    # of an instruction read here, or the code that runs from there is not the code these blocks hold
    read = {i.addr for bl in blocks for i in bl.insns}
    filler = {i.addr: bl.start for bl in every if bl.pad for i in bl.insns}
    after = {a: next((x.start for x in blocks if x.start > a), None) for a in set(filler.values())}
    ways = {t if t not in filler else after[filler[t]] for t in ways} - {None}  # (filler at the end: out of f)
    if not ways <= read:
        return []
    # a block that control arrives in from elsewhere: nothing guards it and, when that is past its start, its
    # own compare may be skipped
    opened = {bl.start for bl in blocks if any(bl.start <= t < bl.insns[-1].end for t in ways)}
    skipped = {bl.start for bl in blocks if any(bl.start < t < bl.insns[-1].end for t in ways)}
    idom = _idoms(blocks, f.lo, tuple(opened))
    ex = sx.Executor(binary)
    regs = values.WIN_ARGREGS if sx.win64(binary) else values.ARGREGS
    from .heuristic import _fmt_name  # a claim writes `name` for a function the file names, as the rules do
    fn = _fmt_name(f.name)
    call_name: dict[int, str] = {}
    imported: set[int] = set()  # the calls of a function the file imports: only its name says how many it takes
    stubs = binary.plt_names()
    for bl in blocks:
        for ins in bl.insns:
            if ins.flow not in ("call", "icall"):
                continue
            n = names(ins.target) if ins.target is not None else None
            if ins.target in stubs:
                imported.add(ins.addr)
            if n is None and ins.flow == "icall":
                from . import callees
                c = callees.at(binary, ins.addr)
                n = c.name if c is not None else None
                if c is not None:
                    imported.add(ins.addr)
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
        if last.flow != "cjump" or len(bl.succs) != 2 or last.target not in bl.succs or bl.start in skipped:
            return None
        if any(cfg._chk_fail_block(blocks, s, names) is not None for s in bl.succs):
            return None  # the stack protector's check, not program logic
        op = cfg.JCC.get(last.mnemonic)
        setter = setter_of(bl) if op is not None else None
        if setter is None or (setter.mnemonic == "cmp" and op in ("<0", ">=0")):  # the sign of a difference that may wrap
            return None
        other = next(s for s in bl.succs if s != last.target)
        taken = _signed(cfg.condition(setter, last), setter)
        fall = _signed(cfg.condition(setter, _Jcc(_REP[_NEG[op]])), setter)
        if taken is None or fall is None or any(w in c for c in (taken, fall) for w in (" taken", " after ", "canary")):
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

    received: dict[int, list] = {}  # call site -> its arguments, with every way in told to the values pass
    try:
        values.flow_values(binary, f, blocks, ways=ways, parts_of=received)
    except Exception:  # noqa: BLE001 - optional: the facts go on without the arguments
        received = {}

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
            # how many it takes is known, so none is a leftover: an import's name says so, while a function of
            # the file that has a library's name may take anything
            if ins.addr in received and ins.addr in imported and arity(name.split("@")[0]) is not None:
                args = [_arg_words(binary, k, v, regs, call_name, shown) for k, v in received[ins.addr]]
                braces = "; ".join(p for p, _ in args)
                words = [w for _, w in args if w]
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


def rows(facts: list[Fact]) -> list[dict]:
    """The facts as a facts.view record's result holds them."""
    return [{"addr": f"{x.addr:#x}", "line": x.line, "claim": x.claim} for x in facts]


def digest(rows: list[dict]) -> str:
    """Of a record's lines and claims. It goes into the record's arguments, which the record's ID covers as
    it covers the text: a claim edited in the database afterwards no longer matches (the ID alone does not
    cover the result, where the claims are)."""
    return hashlib.sha256(canon([[x.get("addr"), x.get("line"), x.get("claim")] for x in rows]).encode()).hexdigest()[:16]


def names_of(binary):
    """names(addr) for build(), as tools.Tools.name gives them."""
    from .inventory import function_starting

    def name(addr: int) -> str | None:
        f = None if binary.name_of(addr) else function_starting(binary, addr)
        return binary.name_of(addr) or (f.name if f else None)
    return name


def stated(binary, addr: int) -> set[str]:
    """The claims today's build() states for the function at addr (`maid recheck` asks: is a picked claim
    still one of them)."""
    from .inventory import function_at
    memo = getattr(binary, "_facts_stated", None)
    if memo is None:
        memo = binary._facts_stated = {}
    f = function_at(binary, addr)
    if f is None or f.kind != "func":
        return set()
    if f.lo not in memo:
        memo[f.lo] = {x.claim for x in build(binary, f, names_of(binary))}
    return memo[f.lo]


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
